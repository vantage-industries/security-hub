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

type DHCPManager struct {
	db         *gorm.DB
	demoGuests bool

	mu           sync.Mutex
	reservations []system.Reservation
	blocked      []string
}

type DHCPOption func(*DHCPManager)

func WithDemoGuests() DHCPOption {
	return func(m *DHCPManager) { m.demoGuests = true }
}

var demoGuestLeases = []system.Lease{
	{MAC: "7811dcaabb01", IPAddress: "192.168.20.30", VLANID: models.VLANGuest,
		Hostname: "redmi-note"},
	{MAC: "9e4c11f0a2b7", IPAddress: "192.168.20.41", VLANID: models.VLANGuest,
		Hostname: "visitor-laptop"},
}

// NewDHCPManager builds a DHCPManager. Like the hostapd mock it takes the database, because
// ActiveLeases now feeds the device observer and a lease table that disagrees with the devices it
// describes would produce phantom address churn rather than a quiet appliance.
func NewDHCPManager(db *gorm.DB, opts ...DHCPOption) *DHCPManager {
	m := &DHCPManager{db: db}
	for _, opt := range opts {
		opt(m)
	}
	return m
}

var _ system.DHCPManager = (*DHCPManager)(nil)

// SyncReservations replaces the whole set, the way rendering a file does.
func (m *DHCPManager) SyncReservations(ctx context.Context, reservations []system.Reservation) error {
	// TODO(system): render the dnsmasq dhcp-hostsfile and SIGHUP the daemon.
	m.mu.Lock()
	defer m.mu.Unlock()

	m.reservations = make([]system.Reservation, len(reservations))
	copy(m.reservations, reservations)
	sort.Slice(m.reservations, func(i, j int) bool { return m.reservations[i].MAC < m.reservations[j].MAC })

	slog.InfoContext(ctx, "mock dhcp: reservations synced", "count", len(reservations))
	return nil
}

func (m *DHCPManager) SyncBlockedDomains(ctx context.Context, domains []string) error {
	// TODO(system): render the dnsmasq servers-file and SIGHUP the daemon.
	m.mu.Lock()
	defer m.mu.Unlock()

	m.blocked = append([]string(nil), domains...)
	sort.Strings(m.blocked)
	return nil
}

func (m *DHCPManager) BlockedDomains() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.blocked...)
}

// Reservations exposes the current set. It is not part of the interface; tests use it to assert
// what was declared.
func (m *DHCPManager) Reservations() []system.Reservation {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]system.Reservation, len(m.reservations))
	copy(out, m.reservations)
	return out
}

// ActiveLeases reports dnsmasq's view of who holds an address, derived from the current leases the
// database already records.
//
// system.Lease stays deliberately distinct from models.IPLease: it represents the DHCP server's own
// view, which the observer reconciles against the database. Deriving it here means the two agree, so
// an observation pass over an unchanged appliance records nothing — a static example would instead
// hand every seeded device a new address on the first tick.
func (m *DHCPManager) ActiveLeases(ctx context.Context) ([]system.Lease, error) {
	// TODO(system): parse dnsmasq's lease file (/var/lib/misc/dnsmasq.leases) for the real table.
	if m.db == nil {
		return m.withDemoGuests(nil), nil
	}

	var rows []struct {
		MAC        string
		IPAddress  string
		VLANID     uint
		Hostname   string
		IsStatic   bool
		LeaseStart time.Time
		LeaseEnd   *time.Time
	}
	err := m.db.WithContext(ctx).Model(&models.IPLease{}).
		Select("ip_leases.mac as mac, ip_leases.ip_address as ip_address, "+
			"ip_leases.vlan_id as vlan_id, ip_leases.is_static as is_static, "+
			"ip_leases.lease_start as lease_start, ip_leases.lease_end as lease_end, "+
			"devices.display_name as hostname").
		Joins("JOIN devices ON devices.id = ip_leases.device_id AND devices.deleted_at IS NULL").
		Where("ip_leases.is_current = ? AND ip_leases.mac <> ''", true).
		Where("devices.is_active = ?", true).
		Order("ip_leases.ip_address asc").
		Scan(&rows).Error
	if err != nil {
		return nil, fmt.Errorf("mock dhcp: derive lease table: %w", err)
	}

	leases := make([]system.Lease, 0, len(rows))
	for _, row := range rows {
		// dnsmasq's lease file always carries an expiry; the database's may be open-ended, so the
		// mock supplies the configured 12h lease time in that case.
		ends := row.LeaseStart.Add(12 * time.Hour)
		if row.LeaseEnd != nil {
			ends = *row.LeaseEnd
		}
		leases = append(leases, system.Lease{
			MAC: row.MAC, IPAddress: row.IPAddress, VLANID: row.VLANID,
			Hostname: row.Hostname, Starts: row.LeaseStart, Ends: ends, IsStatic: row.IsStatic,
		})
	}
	return m.withDemoGuests(leases), nil
}

func (m *DHCPManager) withDemoGuests(leases []system.Lease) []system.Lease {
	if leases == nil {
		leases = []system.Lease{}
	}
	if !m.demoGuests {
		return leases
	}
	now := time.Now().UTC()
	for _, guest := range demoGuestLeases {
		guest.Starts, guest.Ends = now.Add(-90*time.Minute), now.Add(10*time.Hour+30*time.Minute)
		leases = append(leases, guest)
	}
	return leases
}
