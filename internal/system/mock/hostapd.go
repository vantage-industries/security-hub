package mock

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"

	"security-hub/internal/system"
)

// HostapdManager is the mock system.HostapdManager. Nothing here touches hostapd_cli or
// wpa_psk_file; GeneratePSK is the one method that must still be real, since the secret it
// returns is handed to the caller exactly once and never persisted.
type HostapdManager struct {
	mu          sync.Mutex
	assignments []system.PSKAssignment
}

// NewHostapdManager builds a HostapdManager.
func NewHostapdManager() *HostapdManager { return &HostapdManager{} }

var _ system.HostapdManager = (*HostapdManager)(nil)

// pskEntropyBytes is 256 bits of crypto/rand, base64url-encoded into a passphrase well within
// WPA's 63-character limit, comfortably above WiFiSettings.MinPSKEntropy's default of 20.
const pskEntropyBytes = 32

// GeneratePSK returns a real high-entropy secret and an identifier for it. The signature carries
// pskID because DevicePSK.PSKID and Device.PSKID need something to store — the raw secret itself
// is never persisted.
func (m *HostapdManager) GeneratePSK(ctx context.Context, deviceID string) (psk string, pskID string, err error) {
	buf := make([]byte, pskEntropyBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("generate PSK entropy: %w", err)
	}
	psk = base64.RawURLEncoding.EncodeToString(buf)
	pskID = uuid.NewString()
	slog.InfoContext(ctx, "mock hostapd: generated PSK", "device_id", deviceID, "psk_id", pskID)
	return psk, pskID, nil
}

// SyncAssignments records the declared mapping so a test can assert what the reconciler asked
// for. A real implementation renders the wpa_psk_file from exactly this set and reloads.
func (m *HostapdManager) SyncAssignments(ctx context.Context, assignments []system.PSKAssignment) error {
	// TODO(system): render wpa_psk_file from the assignments and hostapd_cli reload_wpa_psk.
	m.mu.Lock()
	defer m.mu.Unlock()

	m.assignments = make([]system.PSKAssignment, len(assignments))
	copy(m.assignments, assignments)
	sort.Slice(m.assignments, func(i, j int) bool { return m.assignments[i].PSKID < m.assignments[j].PSKID })

	slog.InfoContext(ctx, "mock hostapd: assignments synced", "count", len(assignments))
	return nil
}

// Assignments exposes the current mapping. Not part of the interface; tests use it.
func (m *HostapdManager) Assignments() []system.PSKAssignment {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]system.PSKAssignment, len(m.assignments))
	copy(out, m.assignments)
	return out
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
