package service

import (
	"context"
	"errors"
	"fmt"

	"gorm.io/gorm"

	"security-hub/internal/auth"
	"security-hub/internal/database"
	"security-hub/internal/models"
	"security-hub/internal/repository"
)

// NetworkService covers VLANs, policy profiles and the WiFi singleton — the appliance's own
// configuration, as opposed to the devices attached to it.
type NetworkService struct {
	deps Deps
}

func NewNetworkService(deps Deps) *NetworkService { return &NetworkService{deps: deps} }

var (
	ErrProfileNotFound   = errors.New("policy profile not found")
	ErrWiFiNotConfigured = errors.New("wifi settings have not been initialised")
	ErrInvalidWiFi       = errors.New("invalid wifi settings")
)

func (s *NetworkService) ListVLANs(ctx context.Context) ([]models.VLAN, int64, error) {
	return repository.ListVLANs(s.deps.DB.WithContext(ctx))
}

func (s *NetworkService) GetVLAN(ctx context.Context, vid uint) (models.VLAN, error) {
	vlan, err := repository.GetVLAN(s.deps.DB.WithContext(ctx), vid)
	if err != nil {
		return models.VLAN{}, translateNotFound(err, ErrVLANNotFound)
	}
	return vlan, nil
}

func (s *NetworkService) ListDevicesByVLAN(ctx context.Context, vid uint, limit, offset int) ([]models.Device, int64, error) {
	return repository.ListDevicesByVLAN(s.deps.DB.WithContext(ctx), vid, limit, offset)
}

// UpdateVLANRequest carries the three fields PATCH /vlans/:vid may change.
type UpdateVLANRequest struct {
	DisplayName     *string
	ClientIsolation *bool
	PolicyProfileID **uint
	Actor           auth.Actor
}

// UpdateVLAN edits a segment's configuration.
//
// Changing the policy profile re-materialises the VLAN's firewall rules in the same transaction.
// Without that the database would claim one profile while the enforced ruleset still reflected the
// previous one — and since nftables is rendered from the database (CLAUDE.md 1), that divergence
// would persist until something else happened to trigger a rebuild.
func (s *NetworkService) UpdateVLAN(ctx context.Context, vid uint, req UpdateVLANRequest) (models.VLAN, error) {
	var updated models.VLAN

	err := database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		vlan, err := repository.GetVLAN(tx, vid)
		if err != nil {
			return translateNotFound(err, ErrVLANNotFound)
		}

		before := map[string]any{
			"display_name": vlan.DisplayName, "client_isolation": vlan.ClientIsolation,
			"policy_profile_id": uintPtrValue(vlan.PolicyProfileID),
		}

		profileChanged := false
		if req.DisplayName != nil {
			vlan.DisplayName = *req.DisplayName
		}
		if req.ClientIsolation != nil {
			vlan.ClientIsolation = *req.ClientIsolation
		}
		if req.PolicyProfileID != nil {
			target := *req.PolicyProfileID
			if target != nil {
				if _, err := repository.GetPolicyProfile(tx, *target); err != nil {
					return translateNotFound(err, ErrProfileNotFound)
				}
			}
			profileChanged = uintPtrValue(vlan.PolicyProfileID) != uintPtrValue(target)
			vlan.PolicyProfileID = target
		}

		if err := repository.UpdateVLAN(tx, &vlan); err != nil {
			return fmt.Errorf("update vlan: %w", err)
		}
		updated = vlan

		if profileChanged {
			if _, err := MaterializeVLANRules(txCtx, tx, vid); err != nil {
				return err
			}
			if _, err := s.deps.Firewall.Apply(txCtx); err != nil {
				return fmt.Errorf("apply ruleset after profile change: %w", err)
			}
		}

		after := map[string]any{
			"display_name": vlan.DisplayName, "client_isolation": vlan.ClientIsolation,
			"policy_profile_id": uintPtrValue(vlan.PolicyProfileID),
		}
		details, err := auth.CanonicalJSON(map[string]any{
			"changes": auth.DiffMap("vlan", before, after),
		})
		if err != nil {
			return err
		}
		_, err = s.deps.Audit.Append(txCtx, tx, auth.Entry{
			Action: "vlan.update", ResourceType: "vlan", ResourceID: fmt.Sprint(vid),
			Result: models.AuditSuccess, Details: details,
		}.WithActor(req.Actor))
		return err
	})
	return updated, err
}

func (s *NetworkService) ListPolicyProfiles(ctx context.Context) ([]models.PolicyProfile, int64, error) {
	return repository.ListPolicyProfiles(s.deps.DB.WithContext(ctx))
}

func (s *NetworkService) GetPolicyProfile(ctx context.Context, id uint) (models.PolicyProfile, error) {
	profile, err := repository.GetPolicyProfile(s.deps.DB.WithContext(ctx), id)
	if err != nil {
		return models.PolicyProfile{}, translateNotFound(err, ErrProfileNotFound)
	}
	return profile, nil
}

func (s *NetworkService) ListPolicyRules(ctx context.Context, profileID uint) ([]models.PolicyRule, int64, error) {
	if _, err := repository.GetPolicyProfile(s.deps.DB.WithContext(ctx), profileID); err != nil {
		return nil, 0, translateNotFound(err, ErrProfileNotFound)
	}
	return repository.ListPolicyRules(s.deps.DB.WithContext(ctx), profileID)
}

func (s *NetworkService) GetWiFiSettings(ctx context.Context) (models.WiFiSettings, error) {
	settings, err := repository.GetWiFiSettings(s.deps.DB.WithContext(ctx))
	if err != nil {
		return models.WiFiSettings{}, translateNotFound(err, ErrWiFiNotConfigured)
	}
	return settings, nil
}

// UpdateWiFiRequest carries the mutable WiFi fields.
type UpdateWiFiRequest struct {
	SSID          *string
	SecurityMode  *string
	PMFEnabled    *bool
	PMFRequired   *bool
	MinPSKEntropy *int
	Channel       *int
	Band          *string
	Actor         auth.Actor
}

// UpdateWiFi edits the radio configuration.
//
// SSID-per-VLAN is forbidden by the architecture — it breaks the reclassification flow, since the
// VLAN comes from the PSK via hostapd's dynamic_vlan rather than from which network a device joined
// (CLAUDE.md 1, 14). There is therefore exactly one SSID, and this is a singleton row.
func (s *NetworkService) UpdateWiFi(ctx context.Context, req UpdateWiFiRequest) (models.WiFiSettings, error) {
	var updated models.WiFiSettings

	err := database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		settings, err := repository.GetWiFiSettings(tx)
		if err != nil {
			return translateNotFound(err, ErrWiFiNotConfigured)
		}
		before := wifiFields(settings)

		if req.SSID != nil {
			if *req.SSID == "" || len(*req.SSID) > 32 {
				return fmt.Errorf("%w: ssid must be 1-32 characters", ErrInvalidWiFi)
			}
			settings.SSID = *req.SSID
		}
		if req.SecurityMode != nil {
			switch *req.SecurityMode {
			case "wpa2", "wpa3", "wpa2_wpa3_mixed":
				settings.SecurityMode = *req.SecurityMode
			default:
				return fmt.Errorf("%w: unknown security mode %q", ErrInvalidWiFi, *req.SecurityMode)
			}
		}
		if req.PMFEnabled != nil {
			settings.PMFEnabled = *req.PMFEnabled
		}
		if req.PMFRequired != nil {
			settings.PMFRequired = *req.PMFRequired
		}
		if req.MinPSKEntropy != nil {
			settings.MinPSKEntropy = *req.MinPSKEntropy
		}
		if req.Channel != nil {
			settings.Channel = *req.Channel
		}
		if req.Band != nil {
			switch *req.Band {
			case "2_4", "5", "dual":
				settings.Band = *req.Band
			default:
				return fmt.Errorf("%w: unknown band %q", ErrInvalidWiFi, *req.Band)
			}
		}

		// PMF is mandatory for WPA3 (802.11w is part of the SAE requirement), so a configuration
		// that requires WPA3 while disabling PMF is not merely odd — the radio would refuse it.
		if settings.SecurityMode == "wpa3" && !settings.PMFEnabled {
			return fmt.Errorf("%w: wpa3 requires pmf to be enabled", ErrInvalidWiFi)
		}
		if settings.PMFRequired && !settings.PMFEnabled {
			return fmt.Errorf("%w: pmf cannot be required while disabled", ErrInvalidWiFi)
		}

		settings.UpdatedAt = nowUTC()
		if err := repository.UpdateWiFiSettings(tx, &settings); err != nil {
			return fmt.Errorf("update wifi settings: %w", err)
		}
		updated = settings

		if err := s.deps.Hostapd.Reload(txCtx); err != nil {
			return fmt.Errorf("reload hostapd: %w", err)
		}

		details, err := auth.CanonicalJSON(map[string]any{
			"changes": auth.DiffMap("wifi", before, wifiFields(settings)),
		})
		if err != nil {
			return err
		}
		_, err = s.deps.Audit.Append(txCtx, tx, auth.Entry{
			Action: "wifi.update", ResourceType: "wifi", ResourceID: fmt.Sprint(models.WiFiSettingsID),
			Result: models.AuditSuccess, Details: details,
		}.WithActor(req.Actor))
		return err
	})
	return updated, err
}

func wifiFields(s models.WiFiSettings) map[string]any {
	return map[string]any{
		"ssid": s.SSID, "security_mode": s.SecurityMode,
		"pmf_enabled": s.PMFEnabled, "pmf_required": s.PMFRequired,
		"min_psk_entropy": s.MinPSKEntropy, "channel": s.Channel, "band": s.Band,
	}
}

func uintPtrValue(p *uint) any {
	if p == nil {
		return nil
	}
	return *p
}
