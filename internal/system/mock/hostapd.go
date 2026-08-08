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
	"gorm.io/gorm"

	"security-hub/internal/models"
	"security-hub/internal/system"
)

// HostapdManager is the mock system.HostapdManager. Nothing here touches hostapd_cli or
// wpa_psk_file; GeneratePSK is the one method that must still be real, since the secret it
// returns is handed to the caller exactly once and never persisted.
type HostapdManager struct {
	db *gorm.DB

	mu          sync.Mutex
	assignments []system.PSKAssignment
}

// NewHostapdManager builds a HostapdManager. It takes the database because ConnectedStations is no
// longer decoration: the device observer consumes it, so the association table it reports has to
// agree with the devices that exist. A nil db yields an empty table rather than a panic.
func NewHostapdManager(db *gorm.DB) *HostapdManager { return &HostapdManager{db: db} }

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

// ConnectedStations reports the associations the database already describes: every device with an
// open session that holds a PSK, presented the way `hostapd_cli all_sta` would present it — keyed
// by `keyid`, which is the identity anchor the observer matches on.
//
// It is derived rather than hardcoded for one specific reason. The device observer now consumes
// this, and an observer whose source disagrees with the database does not look like a mock: it
// looks like every seeded device disconnecting on the first tick. Deriving the answer makes an
// observation pass over a seeded appliance a no-op, which is exactly what a pass over an appliance
// where nothing has changed should be.
func (m *HostapdManager) ConnectedStations(ctx context.Context) ([]system.Station, error) {
	// TODO(system): parse `hostapd_cli all_sta` (or the control socket directly) for the real
	// association table.
	if m.db == nil {
		return []system.Station{}, nil
	}

	var rows []struct {
		PSKID       string
		MAC         string
		VLANID      uint
		ConnectedAt time.Time
	}
	err := m.db.WithContext(ctx).Model(&models.DeviceSession{}).
		Select("devices.psk_id as psk_id, device_sessions.mac as mac, "+
			"device_sessions.vlan_id as vlan_id, device_sessions.connected_at as connected_at").
		Joins("JOIN devices ON devices.id = device_sessions.device_id AND devices.deleted_at IS NULL").
		Where("device_sessions.disconnected_at IS NULL").
		Where("devices.is_active = ? AND devices.psk_id IS NOT NULL", true).
		Order("device_sessions.connected_at DESC").
		Scan(&rows).Error
	if err != nil {
		return nil, fmt.Errorf("mock hostapd: derive association table: %w", err)
	}

	now := time.Now().UTC()
	stations := make([]system.Station, 0, len(rows))
	for i, row := range rows {
		stations = append(stations, system.Station{
			MAC:         row.MAC,
			PSKID:       row.PSKID,
			VLANID:      row.VLANID,
			ConnectedAt: row.ConnectedAt,
			// Plausible radio figures, varied per station so a UI has something to render. They
			// are the only part of this that is invented.
			SignalDBM:     -42 - i*3,
			RxBytes:       uint64(1_200_000 * (i + 3)),
			TxBytes:       uint64(310_000 * (i + 2)),
			IsAuthorized:  true,
			LastActivity:  now.Add(-time.Duration(2+i) * time.Second),
			SupportedPMF:  true,
			NegotiatedAKM: "wpa2-psk",
		})
	}
	return stations, nil
}
