package mock

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"security-hub/internal/system"
)

// HostapdManager is the mock system.HostapdManager. Nothing here touches hostapd_cli or
// wpa_psk_file; GeneratePSK is the one method that must still be real, since the
// secret it returns is handed to the caller exactly once and never persisted.
type HostapdManager struct{}

// NewHostapdManager builds a HostapdManager. It takes nothing because the mock has no state to
// track between calls beyond the PSK it generates and immediately forgets.
func NewHostapdManager() *HostapdManager { return &HostapdManager{} }

var _ system.HostapdManager = (*HostapdManager)(nil)

// pskEntropyBytes is 256 bits of crypto/rand, base64url-encoded into a passphrase well within
// WPA's 63-character limit, comfortably above WiFiSettings.MinPSKEntropy's default of 20.
const pskEntropyBytes = 32

// GeneratePSK returns a real high-entropy secret and an identifier for it. The signature carries
// pskID because DevicePSK.PSKID and Device.PSKID need something to store — the raw secret itself
// is never persisted.
func (m *HostapdManager) GeneratePSK(ctx context.Context, deviceID string) (psk string, pskID string, err error) {
	// TODO(system): write a wpa_psk_file entry (pskID -> psk, dynamic_vlan target) and reload
	// hostapd, instead of only minting the value and handing it back.
	buf := make([]byte, pskEntropyBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("generate PSK entropy: %w", err)
	}
	psk = base64.RawURLEncoding.EncodeToString(buf)
	pskID = uuid.NewString()
	slog.InfoContext(ctx, "mock hostapd: generated PSK", "device_id", deviceID, "psk_id", pskID)
	return psk, pskID, nil
}

// RevokePSK is a no-op beyond logging. The database-side revocation (DevicePSK.Status,
// Device.PSKID -> nil) is the caller's job; this only represents the hostapd side of it.
func (m *HostapdManager) RevokePSK(ctx context.Context, pskID string) error {
	// TODO(system): remove the wpa_psk_file entry for pskID and reload hostapd so the station can
	// no longer associate.
	slog.InfoContext(ctx, "mock hostapd: revoke PSK", "psk_id", pskID)
	return nil
}

// AssignVLAN is a no-op beyond logging.
func (m *HostapdManager) AssignVLAN(ctx context.Context, pskID string, vid uint) error {
	// TODO(system): rewrite the wpa_psk_file dynamic_vlan mapping for pskID and reload hostapd.
	slog.InfoContext(ctx, "mock hostapd: assign VLAN", "psk_id", pskID, "vid", vid)
	return nil
}

// Reload is a no-op beyond logging.
func (m *HostapdManager) Reload(ctx context.Context) error {
	// TODO(system): invoke hostapd_cli reload_wpa_psk (or equivalent) against the running daemon.
	slog.InfoContext(ctx, "mock hostapd: reload")
	return nil
}

// ConnectedStations returns one plausible synthetic association. The station is the seeded
// trusted-VLAN laptop (seed key "laptop"), so a UI that cross-references stations against
// GET /devices resolves it instead of dangling on an unknown MAC.
func (m *HostapdManager) ConnectedStations(ctx context.Context) ([]system.Station, error) {
	// TODO(system): parse `hostapd_cli all_sta` (or the control socket directly) for the real
	// association table.
	now := time.Now().UTC()
	return []system.Station{
		{
			MAC:           "001a11445566",
			PSKID:         "psk-laptop",
			VLANID:        10,
			SignalDBM:     -47,
			ConnectedAt:   now.Add(-45 * time.Minute),
			RxBytes:       15_482_112,
			TxBytes:       3_221_998,
			IsAuthorized:  true,
			LastActivity:  now.Add(-2 * time.Second),
			SupportedPMF:  true,
			NegotiatedAKM: "wpa3-sae",
		},
	}, nil
}
