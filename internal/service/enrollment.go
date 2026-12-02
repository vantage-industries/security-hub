package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"gorm.io/gorm"

	"security-hub/internal/auth"
	"security-hub/internal/database"
	"security-hub/internal/models"
	"security-hub/internal/repository"
)

var (
	ErrMACInUse         = errors.New("that mac address already belongs to a device")
	ErrMACNotUnicast    = errors.New("that mac address is a group address, not a station address")
	ErrQuarantineClosed = errors.New("the quarantine segment is not deployed")
)

type Credential struct {
	Device     models.Device
	PSK        string
	PSKID      string
	SSID       string
	QRPayload  string
	Generation int
	Sync       SyncOutcome

	OperatorSupplied bool
}

type EnrollRequest struct {
	DisplayName           string
	MAC                   string
	VendorName            string
	ModelName             string
	Notes                 string
	PSK                   string
	NeedsInternetForSetup bool
	Actor                 auth.Actor
}

func (s *DeviceService) Enroll(ctx context.Context, req EnrollRequest) (Credential, error) {
	mac, vendor, randomized, err := s.prepareMAC(ctx, req.MAC)
	if err != nil {
		return Credential{}, err
	}

	settings := s.wifiSettings(ctx)
	passphrase, operatorSupplied, err := resolvePassphrase(req.PSK, settings)
	if err != nil {
		return Credential{}, err
	}

	quarantine, err := repository.GetVLAN(s.deps.DB.WithContext(ctx), models.VLANQuarantine)
	if err != nil {
		return Credential{}, translateNotFound(err, ErrVLANNotFound)
	}
	if !quarantine.IsDeployed {
		return Credential{}, ErrQuarantineClosed
	}

	var cred Credential
	err = database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		if mac != "" {
			switch existing, err := repository.DeviceForMAC(tx, mac); {
			case err == nil:
				return fmt.Errorf("%w: %s is already registered to device %s",
					ErrMACInUse, models.FormatMAC(mac), existing.ID)
			case !errors.Is(err, repository.ErrNotFound):
				return fmt.Errorf("check mac ownership: %w", err)
			}
		}

		now := nowUTC()
		vendorName := req.VendorName
		if vendorName == "" {
			vendorName = vendor
		}
		device := models.Device{
			DisplayName:     req.DisplayName,
			VendorName:      vendorName,
			ModelName:       req.ModelName,
			Notes:           req.Notes,
			VLANID:          models.VLANQuarantine,
			Classification:  models.ClassQuarantine,
			ClassifiedBy:    models.ByUser,
			OnboardingState: models.OnboardingPending,
			FirstSeen:       now,
			IsActive:        true,

			SetupWindowRequested: req.NeedsInternetForSetup,
		}
		if err := repository.CreateDevice(tx, &device); err != nil {
			return fmt.Errorf("create device: %w", err)
		}

		if mac != "" {
			row := models.DeviceMAC{
				DeviceID: device.ID, MAC: mac,
				IsRandomized: randomized, OUIVendor: vendor,
				FirstSeen: now,
			}
			if err := repository.CreateDeviceMAC(tx, &row); err != nil {
				return fmt.Errorf("record mac: %w", err)
			}
		}

		pskID, err := s.issuePSK(txCtx, tx, device.ID, passphrase)
		if err != nil {
			return err
		}

		generation, err := repository.BumpDesiredFirewallGeneration(tx)
		if err != nil {
			return fmt.Errorf("bump desired firewall generation: %w", err)
		}

		details, err := auth.CanonicalJSON(map[string]any{
			"psk_id":            pskID,
			"vlan_id":           models.VLANQuarantine,
			"mac":               models.FormatMAC(mac),
			"operator_supplied": operatorSupplied,
			"setup_window":      req.NeedsInternetForSetup,
		})
		if err != nil {
			return err
		}
		if _, err := s.deps.Audit.Append(txCtx, tx, auth.Entry{
			Action: "device.enroll", ResourceType: "device", ResourceID: device.ID,
			Result: models.AuditSuccess, Details: details,
		}.WithActor(req.Actor)); err != nil {
			return err
		}

		cred = Credential{
			Device: device, PSK: passphrase, PSKID: pskID,
			Generation: generation, OperatorSupplied: operatorSupplied,
		}
		return nil
	})
	if err != nil {
		return Credential{}, err
	}

	s.finishCredential(ctx, &cred, settings.SSID)
	return cred, nil
}

type RotatePSKRequest struct {
	DeviceID              string
	PSK                   string
	NeedsInternetForSetup bool
	Actor                 auth.Actor
}

func (s *DeviceService) RotatePSK(ctx context.Context, req RotatePSKRequest) (Credential, error) {
	settings := s.wifiSettings(ctx)
	passphrase, operatorSupplied, err := resolvePassphrase(req.PSK, settings)
	if err != nil {
		return Credential{}, err
	}
	deviceID, actor := req.DeviceID, req.Actor

	var cred Credential
	err = database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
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

		pskID, err := s.issuePSK(txCtx, tx, deviceID, passphrase)
		if err != nil {
			return err
		}

		if req.NeedsInternetForSetup {
			if err := repository.RequestSetupWindow(tx, deviceID); err != nil {
				return fmt.Errorf("request setup window: %w", err)
			}
		}

		generation, err := repository.BumpDesiredFirewallGeneration(tx)
		if err != nil {
			return fmt.Errorf("bump desired firewall generation: %w", err)
		}

		details, err := auth.CanonicalJSON(map[string]any{
			"previous_psk_id":   derefOrEmpty(previous),
			"new_psk_id":        pskID,
			"operator_supplied": operatorSupplied,
			"setup_window":      req.NeedsInternetForSetup,
		})
		if err != nil {
			return err
		}
		if _, err := s.deps.Audit.Append(txCtx, tx, auth.Entry{
			Action: "device.psk_rotate", ResourceType: "device", ResourceID: deviceID,
			Result: models.AuditSuccess, Details: details,
		}.WithActor(actor)); err != nil {
			return err
		}

		cred = Credential{
			Device: device, PSK: passphrase, PSKID: pskID,
			Generation: generation, OperatorSupplied: operatorSupplied,
		}
		return nil
	})
	if err != nil {
		return Credential{}, err
	}

	s.finishCredential(ctx, &cred, settings.SSID)
	return cred, nil
}

func resolvePassphrase(supplied string, settings models.WiFiSettings) (string, bool, error) {
	if supplied != "" {
		if err := ValidateDevicePassphrase(supplied); err != nil {
			return "", false, err
		}
		return supplied, true, nil
	}
	psk, err := GeneratePassphrase(DevicePSKLength(settings))
	return psk, false, err
}

func (s *DeviceService) wifiSettings(ctx context.Context) models.WiFiSettings {
	settings, err := repository.GetWiFiSettings(s.deps.DB.WithContext(ctx))
	if err != nil {
		slog.WarnContext(ctx, "issuing a device credential without wifi settings; the response "+
			"carries no SSID or QR payload and the key falls back to the default length",
			"error", err)
		return models.WiFiSettings{DevicePSKLength: DefaultDevicePSKLength}
	}
	return settings
}

func (s *DeviceService) issuePSK(ctx context.Context, tx *gorm.DB, deviceID, passphrase string) (string, error) {
	pskID, err := s.deps.Hostapd.RegisterPSK(ctx, deviceID, passphrase)
	if err != nil {
		return "", fmt.Errorf("register psk: %w", err)
	}

	record := models.DevicePSK{
		DeviceID: deviceID, PSKID: pskID,
		Status: models.PSKActive, CreatedAt: nowUTC(),
	}
	if err := repository.CreateDevicePSK(tx, &record); err != nil {
		return "", fmt.Errorf("record psk: %w", err)
	}
	if err := repository.SetDevicePSKID(tx, deviceID, &pskID); err != nil {
		return "", fmt.Errorf("point device at new psk: %w", err)
	}
	return pskID, nil
}

func (s *DeviceService) finishCredential(ctx context.Context, cred *Credential, ssid string) {
	s.rec.Kick()
	waitCtx, cancel := context.WithTimeout(ctx, s.rec.cfg.Wait)
	cred.Sync = s.rec.AwaitApplied(waitCtx, cred.Generation)
	cancel()

	cred.SSID = ssid
	if ssid != "" {
		cred.QRPayload = WiFiQRPayload(ssid, cred.PSK)
	}

	if device, err := repository.GetDevice(s.deps.DB.WithContext(ctx), cred.Device.ID); err == nil {
		cred.Device = device
	}
}

func (s *DeviceService) prepareMAC(ctx context.Context, raw string) (mac, vendor string, randomized bool, err error) {
	if strings.TrimSpace(raw) == "" {
		return "", "", false, nil
	}
	mac, err = models.NormalizeMAC(raw)
	if err != nil {
		return "", "", false, err
	}
	if models.IsMulticast(mac) {
		return "", "", false, fmt.Errorf("%w: %s", ErrMACNotUnicast, models.FormatMAC(mac))
	}

	vendor, randomized, err = s.deps.OUI.Lookup(ctx, mac)
	if err != nil {
		return mac, "", models.IsLocallyAdministered(mac), nil
	}
	return mac, vendor, randomized, nil
}

func WiFiQRPayload(ssid, psk string) string {
	return "WIFI:T:WPA;S:" + escapeQRField(ssid) + ";P:" + escapeQRField(psk) + ";;"
}

func escapeQRField(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch r {
		case '\\', ';', ',', ':', '"':
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func EnrolledButNeverConnected(d models.Device) bool {
	return d.LastSeen == nil && d.PSKID != nil
}
