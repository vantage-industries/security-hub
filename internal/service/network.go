package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"gorm.io/gorm"

	"security-hub/internal/auth"
	"security-hub/internal/database"
	"security-hub/internal/models"
	"security-hub/internal/repository"
	"security-hub/internal/system"
)

type NetworkService struct {
	deps Deps
	rec  *FirewallReconciler
}

func NewNetworkService(deps Deps, rec *FirewallReconciler) *NetworkService {
	return &NetworkService{deps: deps, rec: rec}
}

var (
	ErrProfileNotFound   = errors.New("policy profile not found")
	ErrWiFiNotConfigured = errors.New("wifi settings have not been initialised")
	ErrInvalidWiFi       = errors.New("invalid wifi settings")
	ErrRadioReadOnly     = errors.New("that radio setting is owned by hostapd's own configuration")
)

var radioReadOnlyFields = []string{"security_mode", "pmf_enabled", "pmf_required", "channel", "band"}

func RadioReadOnlyFields() []string {
	return append([]string(nil), radioReadOnlyFields...)
}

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

type UpdateVLANRequest struct {
	DisplayName     *string
	ClientIsolation *bool
	PolicyProfileID **uint
	Actor           auth.Actor
}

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
			// Intent only; the reconciler converges after commit. This response carries no
			// generation, so there is nothing to wait for either.
			if _, err := repository.BumpDesiredFirewallGeneration(tx); err != nil {
				return fmt.Errorf("bump desired firewall generation: %w", err)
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
	if err == nil {
		s.rec.Kick()
	}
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

type UpdateWiFiRequest struct {
	SSID            *string
	SecurityMode    *string
	PMFEnabled      *bool
	PMFRequired     *bool
	MinPSKEntropy   *int
	DevicePSKLength *int
	Channel         *int
	Band            *string
	Actor           auth.Actor
}

func (r UpdateWiFiRequest) readOnlyFields() []string {
	var refused []string
	for _, f := range []struct {
		name string
		set  bool
	}{
		{"security_mode", r.SecurityMode != nil},
		{"pmf_enabled", r.PMFEnabled != nil},
		{"pmf_required", r.PMFRequired != nil},
		{"channel", r.Channel != nil},
		{"band", r.Band != nil},
	} {
		if f.set {
			refused = append(refused, f.name)
		}
	}
	return refused
}

func (s *NetworkService) UpdateWiFi(ctx context.Context, req UpdateWiFiRequest) (models.WiFiSettings, error) {
	var updated models.WiFiSettings

	if refused := req.readOnlyFields(); len(refused) > 0 {
		return models.WiFiSettings{}, fmt.Errorf("%w: %s", ErrRadioReadOnly,
			strings.Join(refused, ", "))
	}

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
		if req.MinPSKEntropy != nil {
			settings.MinPSKEntropy = *req.MinPSKEntropy
		}
		if req.DevicePSKLength != nil {
			settings.DevicePSKLength = *req.DevicePSKLength
		}

		if err := ValidateDevicePSKLength(
			DevicePSKLength(settings), settings.MinPSKEntropy); err != nil {
			return fmt.Errorf("%w: %s", ErrInvalidWiFi, err)
		}

		settings.UpdatedAt = nowUTC()
		if err := repository.UpdateWiFiSettings(tx, &settings); err != nil {
			return fmt.Errorf("update wifi settings: %w", err)
		}
		updated = settings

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

type WiFiReport struct {
	Recorded   models.WiFiSettings
	Radio      system.RadioSettings
	GuestRadio system.RadioSettings
	Divergent  []string
}

func (s *NetworkService) WiFiReport(ctx context.Context) (WiFiReport, error) {
	recorded, err := s.GetWiFiSettings(ctx)
	if err != nil {
		return WiFiReport{}, err
	}
	report := WiFiReport{Recorded: recorded}

	if guest, err := s.deps.Hostapd.GuestRadioSettings(ctx); err != nil {
		slog.WarnContext(ctx, "wifi: could not read the guest radio configuration", "error", err)
	} else {
		report.GuestRadio = guest
	}

	radio, err := s.deps.Hostapd.RadioSettings(ctx)
	if err != nil {
		slog.WarnContext(ctx, "wifi: could not read the radio configuration", "error", err)
		return report, nil
	}
	report.Radio = radio
	if radio.Readable {
		report.Divergent = RadioDivergence(recorded, radio)
	}
	return report, nil
}

func AdoptRadioSettings(ctx context.Context, db *gorm.DB, ap system.HostapdManager) error {
	radio, err := ap.RadioSettings(ctx)
	if err != nil {
		return fmt.Errorf("read radio settings: %w", err)
	}
	if !radio.Readable {
		return nil
	}

	settings, err := repository.GetWiFiSettings(db.WithContext(ctx))
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil
		}
		return fmt.Errorf("load wifi settings: %w", err)
	}

	var adopted []string
	for _, field := range RadioDivergence(settings, radio) {
		if !slices.Contains(radioReadOnlyFields, field) {
			continue
		}
		switch field {
		case "security_mode":
			settings.SecurityMode = radio.SecurityMode
		case "pmf_enabled":
			settings.PMFEnabled = radio.PMFEnabled
		case "pmf_required":
			settings.PMFRequired = radio.PMFRequired
		case "channel":
			settings.Channel = radio.Channel
		case "band":
			settings.Band = radio.Band
		}
		adopted = append(adopted, field)
	}
	if len(adopted) == 0 {
		return nil
	}

	settings.UpdatedAt = nowUTC()
	if err := repository.UpdateWiFiSettings(db.WithContext(ctx), &settings); err != nil {
		return fmt.Errorf("adopt radio settings: %w", err)
	}
	slog.WarnContext(ctx, "adopted the radio's own values for settings this API does not write; "+
		"the record had drifted from the image", "fields", adopted, "config", radio.ConfigPath)
	return nil
}

func RadioDivergence(recorded models.WiFiSettings, actual system.RadioSettings) []string {
	var out []string
	if actual.SSID != "" && actual.SSID != recorded.SSID {
		out = append(out, "ssid")
	}
	if actual.SecurityMode != "" && actual.SecurityMode != recorded.SecurityMode {
		out = append(out, "security_mode")
	}
	if actual.PMFEnabled != recorded.PMFEnabled {
		out = append(out, "pmf_enabled")
	}
	if actual.PMFRequired != recorded.PMFRequired {
		out = append(out, "pmf_required")
	}
	if actual.Channel != 0 && recorded.Channel != 0 && actual.Channel != recorded.Channel {
		out = append(out, "channel")
	}
	if actual.Band != "" && recorded.Band != "" && recorded.Band != "dual" &&
		actual.Band != recorded.Band {
		out = append(out, "band")
	}
	return out
}

func wifiFields(s models.WiFiSettings) map[string]any {
	return map[string]any{
		"ssid": s.SSID, "security_mode": s.SecurityMode,
		"pmf_enabled": s.PMFEnabled, "pmf_required": s.PMFRequired,
		"min_psk_entropy": s.MinPSKEntropy, "device_psk_length": s.DevicePSKLength,
		"channel": s.Channel, "band": s.Band,
	}
}

func uintPtrValue(p *uint) any {
	if p == nil {
		return nil
	}
	return *p
}
