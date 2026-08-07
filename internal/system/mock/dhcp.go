package mock

import (
	"context"
	"log/slog"
	"sort"
	"sync"
	"time"

	"security-hub/internal/system"
)

// DHCPManager is the mock system.DHCPManager. It never touches dnsmasq's config or lease file.
// Reservations are held in memory rather than only logged, so a test can assert what the
// reconciler declared; ActiveLeases returns synthetic data.
type DHCPManager struct {
	mu           sync.Mutex
	reservations []system.Reservation
}

// NewDHCPManager builds a DHCPManager.
func NewDHCPManager() *DHCPManager { return &DHCPManager{} }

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

// Reservations exposes the current set. It is not part of the interface; tests use it to assert
// what was declared.
func (m *DHCPManager) Reservations() []system.Reservation {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]system.Reservation, len(m.reservations))
	copy(out, m.reservations)
	return out
}

// ActiveLeases returns one plausible synthetic lease.
//
// system.Lease is deliberately distinct from models.IPLease: this is meant to represent the DHCP
// server's own view, which a real implementation would reconcile against the database. The mock
// has no such view to report, so it returns a static example instead — pinned to a seeded device
// so a UI that cross-references it against GET /devices resolves it.
func (m *DHCPManager) ActiveLeases(ctx context.Context) ([]system.Lease, error) {
	// TODO(system): parse dnsmasq's lease file (/var/lib/misc/dnsmasq.leases) for the real table.
	now := time.Now().UTC()
	return []system.Lease{
		{
			MAC:       "001a11445566",
			IPAddress: "192.168.10.13",
			VLANID:    10,
			Hostname:  "living-room-laptop",
			Starts:    now.Add(-6 * time.Hour),
			Ends:      now.Add(18 * time.Hour),
			IsStatic:  false,
		},
	}, nil
}
