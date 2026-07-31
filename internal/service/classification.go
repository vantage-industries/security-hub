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

// Domain errors. Handlers map these onto CLAUDE.md 10 codes; the service never speaks HTTP.
var (
	ErrDeviceNotFound  = errors.New("device not found")
	ErrVLANNotFound    = errors.New("vlan not found")
	ErrVLANNotDeployed = errors.New("vlan is not deployed")
	ErrInvalidRule     = errors.New("invalid firewall rule")
	ErrNoAddressesFree = errors.New("no addresses available in the target vlan pool")
	ErrClassMismatch   = errors.New("classification does not match the target vlan")
	ErrNoActiveLease   = errors.New("device has no active lease")
)

// Deps is what the domain services need from the outside world.
//
// The system interfaces are held as interfaces, not concrete mocks, so replacing the mock with a
// real implementation touches only the wiring in cmd/api (CLAUDE.md 7).
type Deps struct {
	DB       *gorm.DB
	Audit    *auth.Appender
	Hostapd  system.HostapdManager
	Firewall system.FirewallRenderer
	DHCP     system.DHCPManager
	Ipset    system.IpsetManager
	OUI      system.OUIResolver
	Suricata system.SuricataReader
	Control  system.SystemController
}

// ClassificationService owns the one reclassification transition in the product.
type ClassificationService struct {
	deps Deps
}

func NewClassificationService(deps Deps) *ClassificationService {
	return &ClassificationService{deps: deps}
}

// ClassifyRequest describes a move into a target segment.
//
// By and Actor are what distinguish the three callers, and they are the *only* things that differ:
// a user reclassifying from the UI (ByUser with their identity), onboarding approval (ByUser),
// automatic fingerprint classification (ByAutoFingerprint), and the IDS isolating a device on its
// own (ByIDSQuarantine with a system actor). CLAUDE.md 8 is explicit that this logic must not be
// duplicated per caller.
type ClassifyRequest struct {
	DeviceID     string
	TargetVLANID uint

	// Classification may be left empty, in which case it is derived from the target VLAN. A
	// caller that does supply it must agree with the VLAN, or the two would drift apart and the
	// classification index would stop describing the segment.
	Classification models.Classification

	By    models.ClassifiedBy
	Actor auth.Actor

	// DisplayName is set by onboarding approval, which names the device as it admits it.
	DisplayName *string

	// OnboardingState records an onboarding decision alongside the move (DECISIONS.md A22).
	OnboardingState *models.OnboardingState

	// AuditAction overrides the recorded action, so onboarding.approve and quarantine.auto appear
	// as themselves rather than all reading device.classify (CLAUDE.md 6.4).
	AuditAction string

	// Reason is free text for the audit entry, e.g. the signature that triggered isolation.
	Reason string
}

// ClassifyResult reports what the transition did, for the response and for the caller's logs.
type ClassifyResult struct {
	Device       models.Device
	PreviousVLAN uint
	NewLeaseIP   string
	RulesApplied int
	Generation   int
}

// Classify performs CLAUDE.md 8's reclassification flow as a single transaction:
//
//  1. update Device.VLANID, Classification, ClassifiedBy, ClassifiedAt;
//  2. close the current IPLease and create a new one in the target VLAN;
//  3. materialise firewall rules from the target VLAN's policy profile;
//  4. call HostapdManager.AssignVLAN and FirewallRenderer.Apply;
//  5. append an AuditLog entry with the before/after VLAN in Details.
//
// All five happen or none do. A partial application is the worst outcome available here: a device
// sitting in a segment whose rules were never materialised is a device with no policy, which for a
// quarantine-first product is precisely the failure the design exists to prevent.
//
// Steps 4's mock implementations resolve their database handle from the context, so they join this
// transaction rather than deadlocking against it on the single connection (DECISIONS.md A38b).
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
			// Mirror the fields SetClassification just wrote so Save does not roll them back.
			device.VLANID, device.Classification, device.ClassifiedBy, device.ClassifiedAt = tgt.vid, tgt.class, req.By, &now
			if err := repository.UpdateDevice(tx, &device); err != nil {
				return fmt.Errorf("update device: %w", err)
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

		// 4. System layer. Both calls are mocked, but their errors are honoured: if the AP cannot
		// be told about the new VLAN, the database must not claim the device moved.
		if device.PSKID != nil {
			if err := s.deps.Hostapd.AssignVLAN(txCtx, *device.PSKID, tgt.vid); err != nil {
				return fmt.Errorf("assign vlan on the access point: %w", err)
			}
		}
		generation, err := s.deps.Firewall.Apply(txCtx)
		if err != nil {
			return fmt.Errorf("apply firewall ruleset: %w", err)
		}

		// 5. Audit. Inside the transaction, so a rolled-back move leaves no record claiming it
		// happened (CLAUDE.md 6.4).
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

	// Reload outside the transaction so the caller sees committed state with relations attached,
	// rather than the pre-update struct the flow was working from.
	device, err := repository.GetDevice(s.deps.DB.WithContext(ctx), req.DeviceID)
	if err == nil {
		result.Device = device
	}
	return result, nil
}

// target bundles the validated destination.
type target struct {
	vid   uint
	class models.Classification
	vlan  models.VLAN
}

// resolveTarget validates the destination before anything is written.
//
// The undeployed check is not belt-and-braces. devices.vlan_id carries a real foreign key to
// vlans.vid once foreign_keys(1) is on, so an unknown VID would surface as a raw SQLite constraint
// error — unreadable to an API client. VLAN 99 is worse: it exists, so the constraint would accept
// it, and a device would be parked in a segment that was never configured (DECISIONS.md A7).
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

// allocateAddress picks the lowest free address in the target VLAN's DHCP pool.
//
// Real DHCP assignment belongs to the DHCP server, but the database is the source of truth for what
// the hub believes (CLAUDE.md 1), and a reclassified device needs a plausible address in its new
// subnet immediately — the UI shows it and firewall rules match on it. Lowest-free keeps the result
// deterministic, which matters for reproducible seeds and tests.
func (s *ClassificationService) allocateAddress(tx *gorm.DB, vlan models.VLAN) (string, error) {
	start, end := vlan.DHCPPoolStart, vlan.DHCPPoolEnd
	if start == "" || end == "" {
		// No pool configured: fall back to the gateway's subnet with a host part derived below.
		// A VLAN with neither pool nor gateway is misconfigured and must not silently produce "".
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

// primaryMAC returns the address to record on the new lease.
//
// A device may have several — a randomising client contributes a new one per association
// (CLAUDE.md 1) — so the most recently seen non-randomised address is preferred, falling back to
// the most recent of any kind. An empty result is legitimate for a device that has been provisioned
// a PSK but never associated.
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

// auditAction picks the recorded action. CLAUDE.md 6.4 distinguishes device.classify,
// onboarding.approve and quarantine.auto, and they must not all collapse into one label — the
// audit trail is how an operator tells "I moved this" from "the IDS moved this".
func auditAction(req ClassifyRequest) string {
	if req.AuditAction != "" {
		return req.AuditAction
	}
	if req.By == models.ByIDSQuarantine {
		return "quarantine.auto"
	}
	return "device.classify"
}

// classifyDetails records the before/after VLAN, which CLAUDE.md 8 requires explicitly.
//
// The payload is assembled field by field through the allow-list rather than reflected off the
// device, so a credential field added to the model later cannot appear here (CLAUDE.md 13.14).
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

	// The change set is embedded as a map rather than as pre-serialised text, so the whole payload
	// goes through one canonical encoding — the audit hash covers this string, and re-marshalling a
	// nested JSON string would not be byte-stable (DECISIONS.md A31).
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
