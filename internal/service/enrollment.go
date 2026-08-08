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
}

type EnrollRequest struct {
	DisplayName string
	MAC         string
	Notes       string
	Actor       auth.Actor
}

func (s *DeviceService) Enroll(ctx context.Context, req EnrollRequest) (Credential, error) {
	mac, vendor, randomized, err := s.prepareMAC(ctx, req.MAC)
	if err != nil {
		return Credential{}, err
	}

	ssid := s.onboardingSSID(ctx)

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
		device := models.Device{
			DisplayName:     req.DisplayName,
			VendorName:      vendor,
			Notes:           req.Notes,
			VLANID:          models.VLANQuarantine,
			Classification:  models.ClassQuarantine,
			ClassifiedBy:    models.ByUser,
			OnboardingState: models.OnboardingPending,
			FirstSeen:       now,
			IsActive:        true,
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

		psk, pskID, err := s.issuePSK(txCtx, tx, device.ID)
		if err != nil {
			return err
		}

		generation, err := repository.BumpDesiredFirewallGeneration(tx)
		if err != nil {
			return fmt.Errorf("bump desired firewall generation: %w", err)
		}

		details, err := auth.CanonicalJSON(map[string]any{
			"psk_id":  pskID,
			"vlan_id": models.VLANQuarantine,
			"mac":     models.FormatMAC(mac),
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

		cred = Credential{Device: device, PSK: psk, PSKID: pskID, Generation: generation}
		return nil
	})
	if err != nil {
		return Credential{}, err
	}

	s.finishCredential(ctx, &cred, ssid)
	return cred, nil
}

func (s *DeviceService) RotatePSK(ctx context.Context, deviceID string, actor auth.Actor) (Credential, error) {
	ssid := s.onboardingSSID(ctx)

	var cred Credential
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

		psk, pskID, err := s.issuePSK(txCtx, tx, deviceID)
		if err != nil {
			return err
		}

		generation, err := repository.BumpDesiredFirewallGeneration(tx)
		if err != nil {
			return fmt.Errorf("bump desired firewall generation: %w", err)
		}

		details, err := auth.CanonicalJSON(map[string]any{
			"previous_psk_id": derefOrEmpty(previous),
			"new_psk_id":      pskID,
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

		cred = Credential{Device: device, PSK: psk, PSKID: pskID, Generation: generation}
		return nil
	})
	if err != nil {
		return Credential{}, err
	}

	s.finishCredential(ctx, &cred, ssid)
	return cred, nil
}

func (s *DeviceService) onboardingSSID(ctx context.Context) string {
	settings, err := repository.GetWiFiSettings(s.deps.DB.WithContext(ctx))
	if err != nil {
		slog.WarnContext(ctx, "issuing a device credential without an SSID to pair it with; "+
			"the response carries no QR payload", "error", err)
		return ""
	}
	return settings.SSID
}

func (s *DeviceService) issuePSK(ctx context.Context, tx *gorm.DB, deviceID string) (string, string, error) {
	psk, pskID, err := s.deps.Hostapd.GeneratePSK(ctx, deviceID)
	if err != nil {
		return "", "", fmt.Errorf("generate psk: %w", err)
	}

	record := models.DevicePSK{
		DeviceID: deviceID, PSKID: pskID,
		Status: models.PSKActive, CreatedAt: nowUTC(),
	}
	if err := repository.CreateDevicePSK(tx, &record); err != nil {
		return "", "", fmt.Errorf("record psk: %w", err)
	}
	if err := repository.SetDevicePSKID(tx, deviceID, &pskID); err != nil {
		return "", "", fmt.Errorf("point device at new psk: %w", err)
	}
	return psk, pskID, nil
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
		// A vendor is a convenience, not a precondition — the device is identified by its PSK.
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
