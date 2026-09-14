package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"gorm.io/gorm"

	"security-hub/internal/auth"
	"security-hub/internal/database"
	"security-hub/internal/models"
	"security-hub/internal/repository"
	"security-hub/internal/system"
)

var (
	ErrDeviceNotFound    = errors.New("device not found")
	ErrVLANNotFound      = errors.New("vlan not found")
	ErrVLANNotDeployed   = errors.New("vlan is not deployed")
	ErrVLANNotAssignable = errors.New(
		"vlan is not a reclassification target: the guest segment is a separate SSID on its own " +
			"radio and carries no per-device PSK, so a device cannot be moved into it")
	ErrInvalidRule     = errors.New("invalid firewall rule")
	ErrNoAddressesFree = errors.New("no addresses available in the target vlan pool")
	ErrClassMismatch   = errors.New("classification does not match the target vlan")
	ErrNoActiveLease   = errors.New("device has no active lease")
)

type Deps struct {
	DB            *gorm.DB
	Audit         *auth.Appender
	Hostapd       system.HostapdManager
	Firewall      system.FirewallRenderer
	DHCP          system.DHCPManager
	Windows       system.InternetWindowManager
	OUI           system.OUIResolver
	Suricata      system.SuricataReader
	Resolver      system.ResolverLogReader
	Discovery     system.DiscoveryListener
	Control       system.SystemController
	Preflight     system.PreflightReporter
	Vulnerability system.VulnerabilityCatalog
}

type ClassificationService struct {
	deps Deps
	rec  *FirewallReconciler
}

func NewClassificationService(deps Deps, rec *FirewallReconciler) *ClassificationService {
	return &ClassificationService{deps: deps, rec: rec}
}

type ClassifyRequest struct {
	DeviceID        string
	TargetVLANID    uint
	Classification  models.Classification
	By              models.ClassifiedBy
	Actor           auth.Actor
	DisplayName     *string
	OnboardingState *models.OnboardingState
	AuditAction     string
	Reason          string
}
type ClassifyResult struct {
	Device       models.Device
	PreviousVLAN uint
	NewLeaseIP   string
	RulesApplied int
	Generation   int         // the desired generation this move bumped
	Sync         SyncOutcome // what the reconciler managed within the wait window
}

func (s *ClassificationService) Classify(ctx context.Context, req ClassifyRequest) (ClassifyResult, error) {
	var result ClassifyResult

	err := database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		device, err := repository.GetDevice(tx, req.DeviceID)
		if err != nil {
			if errors.Is(err, repository.ErrNotFound) {
				return ErrDeviceNotFound
			}
			return fmt.Errorf("load device: %w", err)
		}

		tgt, err := s.resolveTarget(tx, req)
		if err != nil {
			return err
		}

		previousVLAN := device.VLANID
		now := time.Now().UTC()

		// 1. Device row.
		if err := repository.SetClassification(tx, device.ID, tgt.vid, tgt.class, req.By, now); err != nil {
			return fmt.Errorf("set classification: %w", err)
		}
		if req.DisplayName != nil || req.OnboardingState != nil {
			if req.DisplayName != nil {
				device.DisplayName = *req.DisplayName
			}
			if req.OnboardingState != nil {
				device.OnboardingState = *req.OnboardingState
			}
			device.VLANID, device.Classification, device.ClassifiedBy, device.ClassifiedAt = tgt.vid, tgt.class, req.By, &now
			if err := repository.UpdateDevice(tx, &device); err != nil {
				return fmt.Errorf("update device: %w", err)
			}
		}

		if previousVLAN != tgt.vid && device.ReservedIP != nil {
			if err := repository.ClearReservedIP(tx, device.ID); err != nil {
				return fmt.Errorf("clear reservation: %w", err)
			}
		}

		// 2. Leases. A device with no current lease is normal — it may never have associated — so
		// closing nothing is not an error.
		if err := repository.CloseCurrentLease(tx, device.ID); err != nil {
			return fmt.Errorf("close current lease: %w", err)
		}
		leaseIP, err := s.allocateAddress(tx, tgt.vlan)
		if err != nil {
			return err
		}
		mac := primaryMAC(device)
		lease := models.IPLease{
			DeviceID:   device.ID,
			MAC:        mac,
			IPAddress:  leaseIP,
			VLANID:     tgt.vid,
			IsCurrent:  true,
			LeaseStart: now,
		}
		if err := repository.CreateLease(tx, &lease); err != nil {
			return fmt.Errorf("create lease: %w", err)
		}

		// 3. Firewall rules for the target segment.
		ruleCount, err := MaterializeVLANRules(txCtx, tx, tgt.vid)
		if err != nil {
			return err
		}

		// 4. Bump the desired generation. The transaction records intent only; the reconciler
		// converges the firewall and the access point toward it after commit. A rollback of
		// this transaction rolls the bump back too, so nothing is ever reconciled toward
		// state that never committed — and no system call ever runs while the single
		// database connection is held (SYSTEM-INTEGRATION §1).
		generation, err := repository.BumpDesiredFirewallGeneration(tx)
		if err != nil {
			return fmt.Errorf("bump desired firewall generation: %w", err)
		}

		// 5. Audit. Inside the transaction, so a rolled-back move leaves no record claiming it
		// happened.
		details, err := s.classifyDetails(previousVLAN, tgt, req, leaseIP, ruleCount)
		if err != nil {
			return err
		}
		if _, err := s.deps.Audit.Append(txCtx, tx, auth.Entry{
			Action:       auditAction(req),
			ResourceType: "device",
			ResourceID:   device.ID,
			Result:       models.AuditSuccess,
			Details:      details,
		}.WithActor(req.Actor)); err != nil {
			return err
		}

		result = ClassifyResult{
			Device:       device,
			PreviousVLAN: previousVLAN,
			NewLeaseIP:   leaseIP,
			RulesApplied: ruleCount,
			Generation:   generation,
		}
		return nil
	})
	if err != nil {
		return ClassifyResult{}, err
	}

	// Kick strictly after commit — earlier, the reconciler would race a still-open write
	// transaction for the single connection. The wait lives here rather than in the handler
	// so onboarding, quarantine release and IDS auto-quarantine stay on this identical flow;
	// callers that do not care simply ignore Sync.
	s.rec.Kick()
	waitCtx, cancel := context.WithTimeout(ctx, s.rec.cfg.Wait)
	result.Sync = s.rec.AwaitApplied(waitCtx, result.Generation)
	cancel()

	// Reload outside the transaction so the caller sees committed state with relations attached,
	// rather than the pre-update struct the flow was working from.
	device, err := repository.GetDevice(s.deps.DB.WithContext(ctx), req.DeviceID)
	if err == nil {
		result.Device = device
	}
	return result, nil
}

type target struct {
	vid   uint
	class models.Classification
	vlan  models.VLAN
}

func (s *ClassificationService) resolveTarget(tx *gorm.DB, req ClassifyRequest) (target, error) {
	vlan, err := repository.GetVLAN(tx, req.TargetVLANID)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return target{}, ErrVLANNotFound
		}
		return target{}, fmt.Errorf("load target vlan: %w", err)
	}
	if !vlan.IsDeployed {
		return target{}, ErrVLANNotDeployed
	}
	if !models.VLANAssignable(req.TargetVLANID) {
		return target{}, ErrVLANNotAssignable
	}

	class, ok := models.ClassificationForVLAN(req.TargetVLANID)
	if !ok {
		// A deployed VLAN with no classification mapping means the two lists have diverged; refuse
		// rather than write a device with an empty classification.
		return target{}, fmt.Errorf("%w: vlan %d has no classification", ErrVLANNotFound, req.TargetVLANID)
	}
	if req.Classification != "" && req.Classification != class {
		return target{}, fmt.Errorf("%w: vlan %d is %q, not %q",
			ErrClassMismatch, req.TargetVLANID, class, req.Classification)
	}

	return target{vid: req.TargetVLANID, class: class, vlan: vlan}, nil
}

func (s *ClassificationService) allocateAddress(tx *gorm.DB, vlan models.VLAN) (string, error) {
	start, end := vlan.DHCPPoolStart, vlan.DHCPPoolEnd
	if start == "" || end == "" {
		if vlan.GatewayIP == "" {
			return "", fmt.Errorf("%w: vlan %d has no dhcp pool or gateway", ErrNoAddressesFree, vlan.VID)
		}
		start, end = vlan.GatewayIP, vlan.GatewayIP
	}

	first := net.ParseIP(start).To4()
	last := net.ParseIP(end).To4()
	if first == nil || last == nil {
		return "", fmt.Errorf("%w: vlan %d has an unparseable pool (%q-%q)",
			ErrNoAddressesFree, vlan.VID, start, end)
	}

	taken, err := repository.CurrentLeaseIPsInVLAN(tx, vlan.VID)
	if err != nil {
		return "", fmt.Errorf("load leases in vlan %d: %w", vlan.VID, err)
	}
	used := make(map[string]struct{}, len(taken))
	for _, ip := range taken {
		used[ip] = struct{}{}
	}

	for candidate := ipToUint(first); candidate <= ipToUint(last); candidate++ {
		ip := uintToIP(candidate).String()
		if ip == vlan.GatewayIP {
			continue
		}
		if _, inUse := used[ip]; !inUse {
			return ip, nil
		}
	}
	return "", fmt.Errorf("%w: vlan %d pool %s-%s is exhausted", ErrNoAddressesFree, vlan.VID, start, end)
}

func ipToUint(ip net.IP) uint32 {
	v4 := ip.To4()
	return uint32(v4[0])<<24 | uint32(v4[1])<<16 | uint32(v4[2])<<8 | uint32(v4[3])
}

func uintToIP(n uint32) net.IP {
	return net.IPv4(byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
}

func primaryMAC(device models.Device) string {
	var best models.DeviceMAC
	for _, mac := range device.MACs {
		switch {
		case best.MAC == "":
			best = mac
		case best.IsRandomized && !mac.IsRandomized:
			best = mac
		case best.IsRandomized == mac.IsRandomized && newerLastSeen(mac, best):
			best = mac
		}
	}
	return best.MAC
}

func newerLastSeen(candidate, current models.DeviceMAC) bool {
	if candidate.LastSeen == nil {
		return false
	}
	if current.LastSeen == nil {
		return true
	}
	return candidate.LastSeen.After(*current.LastSeen)
}

func auditAction(req ClassifyRequest) string {
	if req.AuditAction != "" {
		return req.AuditAction
	}
	if req.By == models.ByIDSQuarantine {
		return "quarantine.auto"
	}
	return "device.classify"
}

func (s *ClassificationService) classifyDetails(previousVLAN uint, t target, req ClassifyRequest, leaseIP string, ruleCount int) (string, error) {
	before := map[string]any{"vlan_id": previousVLAN}
	after := map[string]any{
		"vlan_id":        t.vid,
		"classification": string(t.class),
		"classified_by":  string(req.By),
	}
	if req.OnboardingState != nil {
		after["onboarding_state"] = string(*req.OnboardingState)
	}
	if req.DisplayName != nil {
		after["display_name"] = *req.DisplayName
	}

	details := map[string]any{
		"changes":       auth.DiffMap("device", before, after),
		"lease_ip":      leaseIP,
		"rules_applied": ruleCount,
	}
	if req.Reason != "" {
		details["reason"] = req.Reason
	}
	return auth.CanonicalJSON(details)
}
