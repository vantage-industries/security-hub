package service

import (
	"context"
	"fmt"
	"time"

	"gorm.io/gorm"

	"security-hub/internal/auth"
	"security-hub/internal/database"
	"security-hub/internal/models"
	"security-hub/internal/repository"
)

// SetupWindowDuration is how long a device gets to finish its own first-run setup. Fixed rather
// than configurable: it is long enough for a vendor app to pair and short enough that a device
// abandoned mid-install closes its own hole.
const SetupWindowDuration = 15 * time.Minute

// setupWindowPorts is what a startup grant opens, and deliberately not "the internet". Pairing
// needs to resolve a name, set a clock and reach an HTTPS endpoint; nothing else a device tries
// during setup is part of pairing. The omissions matter as much as the entries — 853 is absent,
// so DoT cannot be used to route around the hub's resolver and the DNS record stays a record of
// what the device actually talked to.
var setupWindowPorts = []struct {
	protocol string
	port     int
}{
	{"udp", 53},
	{"tcp", 53},
	{"udp", 123},
	{"tcp", 443},
}

// armSetupWindows grants the startup window to every device that asked for one at enrolment and
// has now been seen on the network.
//
// This runs in the reconciler rather than the observer because it writes intent: it creates
// firewall rules and bumps the desired generation. The observer records what the radio and the
// DHCP server report and never does either, so that a device can never steer its own access.
// The operator's decision was made at enrolment; this is only the device arriving to collect it.
func (r *FirewallReconciler) armSetupWindows(ctx context.Context) error {
	pending, err := repository.DevicesAwaitingSetupWindow(r.deps.DB.WithContext(ctx))
	if err != nil {
		return fmt.Errorf("load devices awaiting a setup window: %w", err)
	}
	for _, p := range pending {
		if err := r.armSetupWindow(ctx, p); err != nil {
			return fmt.Errorf("arm setup window for device %s: %w", p.DeviceID, err)
		}
	}
	return nil
}

func (r *FirewallReconciler) armSetupWindow(ctx context.Context, p repository.PendingSetupWindow) error {
	return database.Tx(ctx, r.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		now := nowUTC()
		expires := now.Add(SetupWindowDuration)
		deviceID := p.DeviceID

		for _, s := range setupWindowPorts {
			port := s.port
			rule := models.FirewallRule{
				Scope: models.ScopeDevice, DeviceID: &deviceID,
				Origin: models.OriginUser, Priority: PriorityInternetWindow,
				Direction: models.DirectionEgress, DstZone: "internet",
				Protocol: s.protocol, DstPort: &port,
				DstIP: p.IPAddress, Action: models.ActionAccept,
				ExpiresAt: &expires, Enabled: true,
				Comment:   "setup window",
				CreatedAt: now, UpdatedAt: now,
			}
			if err := ValidateRuleScope(rule); err != nil {
				return err
			}
			if err := repository.CreateFirewallRule(tx, &rule); err != nil {
				return fmt.Errorf("create setup window rule: %w", err)
			}
		}

		if err := repository.MarkSetupWindowArmed(tx, deviceID, now); err != nil {
			return fmt.Errorf("mark setup window armed: %w", err)
		}
		if _, err := repository.BumpDesiredFirewallGeneration(tx); err != nil {
			return fmt.Errorf("bump desired firewall generation: %w", err)
		}

		details, err := auth.CanonicalJSON(map[string]any{
			"trigger":    "setup",
			"minutes":    int(SetupWindowDuration / time.Minute),
			"ip_address": p.IPAddress,
			"expires_at": expires.Format(time.RFC3339),
		})
		if err != nil {
			return err
		}
		// No actor: nobody clicked anything at this instant.
		_, err = r.deps.Audit.Append(txCtx, tx, auth.Entry{
			Action: "device.internet_window_grant", ResourceType: "device", ResourceID: deviceID,
			Result: models.AuditSuccess, Details: details,
		})
		return err
	})
}
