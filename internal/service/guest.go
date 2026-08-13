package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sort"
	"time"

	"security-hub/internal/auth"
	"security-hub/internal/models"
	"security-hub/internal/repository"
	"security-hub/internal/system"
)

var ErrGuestSecretUnreadable = errors.New("the guest passphrase could not be read")

type GuestClient struct {
	MAC        string
	IPAddress  string
	Hostname   string
	Vendor     string
	Randomized bool
	LeaseStart time.Time
	LeaseEnd   time.Time
	IsStatic   bool
}

func (s *NetworkService) GuestClients(ctx context.Context) ([]GuestClient, error) {
	leases, err := s.deps.DHCP.ActiveLeases(ctx)
	if err != nil {
		return nil, fmt.Errorf("read active leases: %w", err)
	}

	db := s.deps.DB.WithContext(ctx)
	out := make([]GuestClient, 0)
	for _, lease := range leases {
		if lease.VLANID != models.VLANGuest || lease.MAC == "" || lease.IPAddress == "" {
			continue
		}
		if _, err := repository.DeviceForMAC(db, lease.MAC); err == nil {
			slog.WarnContext(ctx, "guest: a lease on the guest segment is held by an enrolled device",
				"mac", lease.MAC, "address", lease.IPAddress)
			continue
		} else if !errors.Is(err, repository.ErrNotFound) {
			return nil, fmt.Errorf("resolve guest lease owner: %w", err)
		}

		client := GuestClient{
			MAC: lease.MAC, IPAddress: lease.IPAddress, Hostname: lease.Hostname,
			LeaseStart: lease.Starts, LeaseEnd: lease.Ends, IsStatic: lease.IsStatic,
		}
		vendor, randomized, err := s.deps.OUI.Lookup(ctx, lease.MAC)
		if err != nil {
			slog.WarnContext(ctx, "guest: vendor lookup failed", "mac", lease.MAC, "error", err)
		} else {
			client.Vendor, client.Randomized = vendor, randomized
		}
		out = append(out, client)
	}

	sort.Slice(out, func(i, j int) bool { return lessIP(out[i].IPAddress, out[j].IPAddress) })
	return out, nil
}

func lessIP(a, b string) bool {
	ipA, ipB := net.ParseIP(a).To16(), net.ParseIP(b).To16()
	if ipA == nil || ipB == nil {
		return a < b
	}
	for i := range ipA {
		if ipA[i] != ipB[i] {
			return ipA[i] < ipB[i]
		}
	}
	return false
}

func (s *NetworkService) GuestRadio(ctx context.Context) (system.RadioSettings, error) {
	radio, err := s.deps.Hostapd.GuestRadioSettings(ctx)
	if err != nil {
		return system.RadioSettings{}, fmt.Errorf("read the guest radio configuration: %w", err)
	}
	return radio, nil
}

type GuestCredentialResult struct {
	SSID       string
	Passphrase string
	QRPayload  string
	ConfigPath string
}

func (s *NetworkService) GuestCredential(
	ctx context.Context, actor auth.Actor,
) (GuestCredentialResult, error) {
	cred, err := s.deps.Hostapd.GuestCredential(ctx)
	if err != nil {
		return GuestCredentialResult{}, fmt.Errorf("read the guest credential: %w", err)
	}
	if !cred.Readable || cred.Passphrase == "" {
		reason := cred.Unreadable
		if reason == "" {
			reason = "the guest hostapd config declares no passphrase"
		}
		return GuestCredentialResult{}, fmt.Errorf("%w: %s", ErrGuestSecretUnreadable, reason)
	}

	details, err := auth.CanonicalJSON(map[string]any{
		"interface": cred.Interface, "ssid": cred.SSID, "config_path": cred.ConfigPath,
	})
	if err != nil {
		return GuestCredentialResult{}, err
	}
	if _, err := s.deps.Audit.Append(ctx, s.deps.DB, auth.Entry{
		Action: "wifi.guest_credential_read", ResourceType: "wifi", ResourceID: cred.Interface,
		Result: models.AuditSuccess, Details: details,
	}.WithActor(actor)); err != nil {
		return GuestCredentialResult{}, err
	}

	return GuestCredentialResult{
		SSID: cred.SSID, Passphrase: cred.Passphrase, ConfigPath: cred.ConfigPath,
		QRPayload: WiFiQRPayload(cred.SSID, cred.Passphrase),
	}, nil
}
