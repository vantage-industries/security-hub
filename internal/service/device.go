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
)

// DeviceService owns everything about a device except the segment it lives in, which belongs to
// ClassificationService.
type DeviceService struct {
	deps Deps
}

func NewDeviceService(deps Deps) *DeviceService { return &DeviceService{deps: deps} }

var (
	ErrIPOutsideSubnet = errors.New("address is outside the device's vlan subnet")
	ErrIPInUse         = errors.New("address is already leased to another device")
	ErrNoPSK           = errors.New("device has no active psk")
)

func nowUTC() time.Time { return time.Now().UTC() }

// List and Get are thin pass-throughs; the filtering lives in the repository so GET /devices and
// GET /vlans/:vid/devices cannot drift apart.
func (s *DeviceService) List(ctx context.Context, filter repository.DeviceFilter, limit, offset int) ([]models.Device, int64, error) {
	return repository.ListDevices(s.deps.DB.WithContext(ctx), filter, limit, offset)
}

func (s *DeviceService) Get(ctx context.Context, id string) (models.Device, error) {
	device, err := repository.GetDevice(s.deps.DB.WithContext(ctx), id)
	if err != nil {
		return models.Device{}, translateNotFound(err, ErrDeviceNotFound)
	}
	return device, nil
}

// UpdateRequest carries the two fields PATCH /devices/:id may change. Both are pointers so
// "absent" and "set to empty" stay distinguishable — clearing a note is a legitimate edit.
type UpdateRequest struct {
	DisplayName *string
	Notes       *string
	Actor       auth.Actor
}

func (s *DeviceService) Update(ctx context.Context, id string, req UpdateRequest) (models.Device, error) {
	var updated models.Device

	err := database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		device, err := repository.GetDevice(tx, id)
		if err != nil {
			return translateNotFound(err, ErrDeviceNotFound)
		}

		before := map[string]any{"display_name": device.DisplayName, "notes": device.Notes}
		if req.DisplayName != nil {
			device.DisplayName = *req.DisplayName
		}
		if req.Notes != nil {
			device.Notes = *req.Notes
		}
		after := map[string]any{"display_name": device.DisplayName, "notes": device.Notes}

		if err := repository.UpdateDevice(tx, &device); err != nil {
			return fmt.Errorf("update device: %w", err)
		}
		updated = device

		return s.audit(txCtx, tx, req.Actor, "device.update", id, before, after)
	})
	return updated, err
}

// Delete soft-deletes a device and unwinds everything that would otherwise outlive it.
//
// The PSK is revoked as part of this: leaving a live PSK for a deleted device would let it
// reassociate and reappear, which is the one thing deletion must prevent (DECISIONS.md A8).
func (s *DeviceService) Delete(ctx context.Context, id string, actor auth.Actor) error {
	return database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		device, err := repository.GetDevice(tx, id)
		if err != nil {
			return translateNotFound(err, ErrDeviceNotFound)
		}

		if err := s.revokeDevicePSK(txCtx, tx, device, "device_deleted"); err != nil {
			return err
		}
		if err := repository.SoftDelete(tx, id); err != nil {
			return fmt.Errorf("soft delete: %w", err)
		}

		return s.audit(txCtx, tx, actor, "device.delete", id,
			map[string]any{"is_active": device.IsActive},
			map[string]any{"is_active": false})
	})
}

// RotatePSK issues a new PSK and retires the old one.
//
// The secret is returned to the caller and never stored: GeneratePSK hands it back, the handler
// shows it once, and only the identifier reaches the database (CLAUDE.md 13.14, DECISIONS.md A10).
func (s *DeviceService) RotatePSK(ctx context.Context, deviceID string, actor auth.Actor) (string, error) {
	var secret string

	err := database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		device, err := repository.GetDevice(tx, deviceID)
		if err != nil {
			return translateNotFound(err, ErrDeviceNotFound)
		}

		previous := device.PSKID
		if previous != nil {
			if err := s.revokeDevicePSK(txCtx, tx, device, "rotated"); err != nil {
				return err
			}
		}

		psk, pskID, err := s.deps.Hostapd.GeneratePSK(txCtx, deviceID)
		if err != nil {
			return fmt.Errorf("generate psk: %w", err)
		}

		record := models.DevicePSK{
			DeviceID: deviceID, PSKID: pskID,
			Status: models.PSKActive, CreatedAt: nowUTC(),
		}
		if err := repository.CreateDevicePSK(tx, &record); err != nil {
			return fmt.Errorf("record psk: %w", err)
		}
		if err := repository.SetDevicePSKID(tx, deviceID, &pskID); err != nil {
			return fmt.Errorf("point device at new psk: %w", err)
		}

		// The device must be told which VLAN this PSK maps to, or it would associate into
		// whatever the AP defaults to rather than its assigned segment.
		if err := s.deps.Hostapd.AssignVLAN(txCtx, pskID, device.VLANID); err != nil {
			return fmt.Errorf("assign vlan for new psk: %w", err)
		}

		secret = psk

		// The audit records that a rotation happened and which identifier is now current. The
		// secret itself must never appear here.
		details, err := auth.CanonicalJSON(map[string]any{
			"previous_psk_id": derefOrEmpty(previous),
			"new_psk_id":      pskID,
		})
		if err != nil {
			return err
		}
		_, err = s.deps.Audit.Append(txCtx, tx, auth.Entry{
			Action: "device.psk_rotate", ResourceType: "device", ResourceID: deviceID,
			Result: models.AuditSuccess, Details: details,
		}.WithActor(actor))
		return err
	})
	if err != nil {
		return "", err
	}
	return secret, nil
}

// RevokePSK retires a device's PSK without issuing a replacement, cutting it off the network until
// an administrator rotates a new one.
func (s *DeviceService) RevokePSK(ctx context.Context, deviceID string, actor auth.Actor) error {
	return database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		device, err := repository.GetDevice(tx, deviceID)
		if err != nil {
			return translateNotFound(err, ErrDeviceNotFound)
		}
		if device.PSKID == nil {
			return ErrNoPSK
		}
		revoked := *device.PSKID

		if err := s.revokeDevicePSK(txCtx, tx, device, "revoked"); err != nil {
			return err
		}

		details, err := auth.CanonicalJSON(map[string]any{"revoked_psk_id": revoked})
		if err != nil {
			return err
		}
		_, err = s.deps.Audit.Append(txCtx, tx, auth.Entry{
			Action: "device.psk_revoke", ResourceType: "device", ResourceID: deviceID,
			Result: models.AuditSuccess, Details: details,
		}.WithActor(actor))
		return err
	})
}

// SetStaticIP pins a device to an address via a DHCP reservation.
//
// The address is validated against the device's own VLAN subnet before anything is written. A
// reservation outside the subnet is not merely wrong, it is unreachable — the device would take the
// lease and then be unroutable, which looks like a hardware fault rather than a configuration one.
func (s *DeviceService) SetStaticIP(ctx context.Context, deviceID, ip string, actor auth.Actor) error {
	return database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		device, err := repository.GetDevice(tx, deviceID)
		if err != nil {
			return translateNotFound(err, ErrDeviceNotFound)
		}
		vlan, err := repository.GetVLAN(tx, device.VLANID)
		if err != nil {
			return translateNotFound(err, ErrVLANNotFound)
		}
		if err := assertInSubnet(ip, vlan.SubnetCIDR); err != nil {
			return err
		}
		if err := s.assertAddressFree(tx, device.VLANID, ip, deviceID); err != nil {
			return err
		}

		lease, err := repository.GetCurrentDeviceLease(tx, deviceID)
		if err != nil {
			return translateNotFound(err, ErrNoActiveLease)
		}
		before := lease.IPAddress

		if err := repository.SetStaticIP(tx, deviceID, ip); err != nil {
			return translateNotFound(err, ErrNoActiveLease)
		}
		if err := s.deps.DHCP.SetReservation(txCtx, lease.MAC, ip, device.VLANID); err != nil {
			return fmt.Errorf("set dhcp reservation: %w", err)
		}

		details, err := auth.CanonicalJSON(map[string]any{"from": before, "to": ip})
		if err != nil {
			return err
		}
		_, err = s.deps.Audit.Append(txCtx, tx, auth.Entry{
			Action: "device.static_ip_set", ResourceType: "device", ResourceID: deviceID,
			Result: models.AuditSuccess, Details: details,
		}.WithActor(actor))
		return err
	})
}

// ClearStaticIP releases the reservation, returning the device to dynamic assignment.
func (s *DeviceService) ClearStaticIP(ctx context.Context, deviceID string, actor auth.Actor) error {
	return database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		lease, err := repository.GetCurrentDeviceLease(tx, deviceID)
		if err != nil {
			return translateNotFound(err, ErrNoActiveLease)
		}
		if err := repository.ClearStaticIP(tx, deviceID); err != nil {
			return translateNotFound(err, ErrNoActiveLease)
		}
		if err := s.deps.DHCP.RemoveReservation(txCtx, lease.MAC); err != nil {
			return fmt.Errorf("remove dhcp reservation: %w", err)
		}

		details, err := auth.CanonicalJSON(map[string]any{"released": lease.IPAddress})
		if err != nil {
			return err
		}
		_, err = s.deps.Audit.Append(txCtx, tx, auth.Entry{
			Action: "device.static_ip_set", ResourceType: "device", ResourceID: deviceID,
			Result: models.AuditSuccess, Details: details,
		}.WithActor(actor))
		return err
	})
}

// GrantInternetWindow opens a timed internet exception for one device.
//
// This is the shape DECISIONS.md A20 fixes: one device-scoped, Origin=user rule with ExpiresAt,
// matched against the device's *current* lease address, plus an ipset entry whose kernel-side
// timeout does the actual enforcing. The database records intent; nothing sweeps expired rows, so
// every read path applies the canonical active predicate instead.
func (s *DeviceService) GrantInternetWindow(ctx context.Context, deviceID string, minutes int, actor auth.Actor) (models.FirewallRule, error) {
	var rule models.FirewallRule

	err := database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		if _, err := repository.GetDevice(tx, deviceID); err != nil {
			return translateNotFound(err, ErrDeviceNotFound)
		}
		lease, err := repository.GetCurrentDeviceLease(tx, deviceID)
		if err != nil {
			return translateNotFound(err, ErrNoActiveLease)
		}

		ttl := time.Duration(minutes) * time.Minute
		expires := nowUTC().Add(ttl)
		id := deviceID
		rule = models.FirewallRule{
			Scope: models.ScopeDevice, DeviceID: &id,
			Origin: models.OriginUser, Priority: 100,
			Direction: models.DirectionEgress, DstZone: "internet",
			DstIP: lease.IPAddress, Action: models.ActionAccept,
			ExpiresAt: &expires, Enabled: true,
			Comment:   fmt.Sprintf("internet window (%d min)", minutes),
			CreatedAt: nowUTC(), UpdatedAt: nowUTC(),
		}
		if err := ValidateRuleScope(rule); err != nil {
			return err
		}
		if err := repository.CreateFirewallRule(tx, &rule); err != nil {
			return fmt.Errorf("create window rule: %w", err)
		}
		if err := s.deps.Ipset.GrantInternetWindow(txCtx, lease.IPAddress, ttl); err != nil {
			return fmt.Errorf("grant ipset window: %w", err)
		}

		details, err := auth.CanonicalJSON(map[string]any{
			"minutes": minutes, "ip_address": lease.IPAddress,
			"expires_at": expires.Format(time.RFC3339),
		})
		if err != nil {
			return err
		}
		_, err = s.deps.Audit.Append(txCtx, tx, auth.Entry{
			Action: "device.internet_window_grant", ResourceType: "device", ResourceID: deviceID,
			Result: models.AuditSuccess, Details: details,
		}.WithActor(actor))
		return err
	})
	return rule, err
}

// RevokeInternetWindow closes any open window early.
func (s *DeviceService) RevokeInternetWindow(ctx context.Context, deviceID string, actor auth.Actor) error {
	return database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		lease, leaseErr := repository.GetCurrentDeviceLease(tx, deviceID)

		// Disable every active window rule for the device rather than a single one: a caller may
		// have granted twice, and leaving one live would silently keep access open.
		if err := tx.Model(&models.FirewallRule{}).
			Where("scope = ? AND device_id = ? AND origin = ? AND expires_at IS NOT NULL AND enabled = ?",
				models.ScopeDevice, deviceID, models.OriginUser, true).
			Update("enabled", false).Error; err != nil {
			return fmt.Errorf("disable window rules: %w", err)
		}

		if leaseErr == nil {
			if err := s.deps.Ipset.RevokeInternetWindow(txCtx, lease.IPAddress); err != nil {
				return fmt.Errorf("revoke ipset window: %w", err)
			}
		}

		_, err := s.deps.Audit.Append(txCtx, tx, auth.Entry{
			Action: "device.internet_window_revoke", ResourceType: "device", ResourceID: deviceID,
			Result: models.AuditSuccess,
		}.WithActor(actor))
		return err
	})
}

// revokeDevicePSK is the shared retire-a-PSK step; see OnboardingService.revokePSK for the NULL
// rationale.
func (s *DeviceService) revokeDevicePSK(ctx context.Context, tx *gorm.DB, device models.Device, reason string) error {
	if device.PSKID == nil {
		return nil
	}
	if err := s.deps.Hostapd.RevokePSK(ctx, *device.PSKID); err != nil {
		return fmt.Errorf("revoke psk on the access point: %w", err)
	}
	if err := repository.RevokeDevicePSK(tx, *device.PSKID, reason, nowUTC()); err != nil &&
		!errors.Is(err, repository.ErrNotFound) {
		return fmt.Errorf("record psk revocation: %w", err)
	}
	if err := repository.SetDevicePSKID(tx, device.ID, nil); err != nil {
		return fmt.Errorf("clear device psk: %w", err)
	}
	return nil
}

// assertAddressFree rejects an address another device currently holds, so a reservation cannot
// silently create a duplicate that makes device-scoped firewall rules match the wrong host.
func (s *DeviceService) assertAddressFree(tx *gorm.DB, vid uint, ip, exceptDeviceID string) error {
	var count int64
	err := tx.Model(&models.IPLease{}).
		Where("vlan_id = ? AND ip_address = ? AND device_id <> ?", vid, ip, exceptDeviceID).
		Scopes(repository.CurrentLease).
		Count(&count).Error
	if err != nil {
		return fmt.Errorf("check address availability: %w", err)
	}
	if count > 0 {
		return ErrIPInUse
	}
	return nil
}

func assertInSubnet(ip, cidr string) error {
	addr := net.ParseIP(ip)
	if addr == nil {
		return fmt.Errorf("%w: %q is not an IP address", ErrIPOutsideSubnet, ip)
	}
	_, subnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return fmt.Errorf("%w: vlan subnet %q is unparseable", ErrIPOutsideSubnet, cidr)
	}
	if !subnet.Contains(addr) {
		return fmt.Errorf("%w: %s is not inside %s", ErrIPOutsideSubnet, ip, cidr)
	}
	return nil
}

func derefOrEmpty(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// audit writes an allow-listed device diff.
func (s *DeviceService) audit(ctx context.Context, tx *gorm.DB, actor auth.Actor, action, id string, before, after map[string]any) error {
	details, err := auth.CanonicalJSON(map[string]any{
		"changes": auth.DiffMap("device", before, after),
	})
	if err != nil {
		return err
	}
	_, err = s.deps.Audit.Append(ctx, tx, auth.Entry{
		Action: action, ResourceType: "device", ResourceID: id,
		Result: models.AuditSuccess, Details: details,
	}.WithActor(actor))
	return err
}

// Device sub-resource listings. These live here rather than being called from the handler so the
// dependency direction stays one-way: handlers know about services, never about repositories.

func (s *DeviceService) ListSessions(ctx context.Context, deviceID string, limit, offset int) ([]models.DeviceSession, int64, error) {
	return repository.ListDeviceSessions(s.deps.DB.WithContext(ctx), deviceID, limit, offset)
}

func (s *DeviceService) ListLeases(ctx context.Context, deviceID string, limit, offset int) ([]models.IPLease, int64, error) {
	return repository.ListDeviceLeases(s.deps.DB.WithContext(ctx), deviceID, limit, offset)
}

func (s *DeviceService) ListFingerprints(ctx context.Context, deviceID string, limit, offset int) ([]models.DeviceFingerprint, int64, error) {
	return repository.ListDeviceFingerprints(s.deps.DB.WithContext(ctx), deviceID, limit, offset)
}
