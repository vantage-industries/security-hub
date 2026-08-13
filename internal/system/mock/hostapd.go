package mock

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"time"

	"gorm.io/gorm"

	"security-hub/internal/models"
	"security-hub/internal/system"
)

type HostapdManager struct {
	db *gorm.DB

	mu          sync.Mutex
	assignments []system.PSKAssignment
	deauthed    []string
}

func NewHostapdManager(db *gorm.DB) *HostapdManager { return &HostapdManager{db: db} }

var _ system.HostapdManager = (*HostapdManager)(nil)

func (m *HostapdManager) RegisterPSK(ctx context.Context, deviceID, passphrase string) (string, error) {
	// TODO(system): the real implementation holds this until wpa_psk_file is rendered.
	if n := len(passphrase); n < 8 || n > 63 {
		return "", fmt.Errorf("mock hostapd: passphrase must be 8..63 characters, got %d", n)
	}
	pskID, err := system.NewPSKID()
	if err != nil {
		return "", err
	}
	slog.InfoContext(ctx, "mock hostapd: registered PSK", "device_id", deviceID, "psk_id", pskID)
	return pskID, nil
}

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

func (m *HostapdManager) RadioSettings(ctx context.Context) (system.RadioSettings, error) {
	settings := system.RadioSettings{
		Interface: "wlan1", ConfigPath: "mock", Readable: true,
	}
	if m.db == nil {
		return settings, nil
	}

	var recorded models.WiFiSettings
	if err := m.db.WithContext(ctx).First(&recorded, models.WiFiSettingsID).Error; err != nil {
		return system.RadioSettings{Interface: "wlan1", Unreadable: err.Error()}, nil
	}
	settings.SSID = recorded.SSID
	settings.SecurityMode = recorded.SecurityMode
	settings.PMFEnabled, settings.PMFRequired = recorded.PMFEnabled, recorded.PMFRequired
	settings.Channel, settings.Band = recorded.Channel, recorded.Band
	return settings, nil
}

func (m *HostapdManager) GuestRadioSettings(ctx context.Context) (system.RadioSettings, error) {
	return system.RadioSettings{
		Interface: "wlan0", ConfigPath: "mock", Readable: true,
		SSID: mockGuestSSID, SecurityMode: "wpa2", PMFEnabled: true,
		Channel: 6, Band: "2_4",
	}, nil
}

func (m *HostapdManager) GuestCredential(ctx context.Context) (system.GuestCredential, error) {
	return system.GuestCredential{
		Interface: "wlan0", ConfigPath: "mock", Readable: true,
		SSID: mockGuestSSID, Passphrase: mockGuestPassphrase,
	}, nil
}

const (
	mockGuestSSID       = "VantageOS-Guest"
	mockGuestPassphrase = "mock-guest-passphrase"
)

func (m *HostapdManager) Deauthenticate(ctx context.Context, mac string) error {
	// TODO(system): hostapd_cli deauthenticate <mac>.
	m.mu.Lock()
	m.deauthed = append(m.deauthed, mac)
	m.mu.Unlock()

	slog.InfoContext(ctx, "mock hostapd: station deauthenticated", "mac", mac)
	return nil
}

func (m *HostapdManager) Deauthenticated() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.deauthed...)
}

func (m *HostapdManager) Assignments() []system.PSKAssignment {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]system.PSKAssignment, len(m.assignments))
	copy(out, m.assignments)
	return out
}

func (m *HostapdManager) ConnectedStations(ctx context.Context) ([]system.Station, error) {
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
