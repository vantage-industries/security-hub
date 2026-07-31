package mock

import (
	"context"
	"log/slog"
	"time"

	"security-hub/internal/system"
)

// DHCPManager is the mock system.DHCPManager. It never touches dnsmasq's config or lease file
// (CLAUDE.md 14); every method logs the call it would have made and returns synthetic data.
type DHCPManager struct{}

// NewDHCPManager builds a DHCPManager.
func NewDHCPManager() *DHCPManager { return &DHCPManager{} }

var _ system.DHCPManager = (*DHCPManager)(nil)

// SetReservation is a no-op beyond logging.
func (m *DHCPManager) SetReservation(ctx context.Context, mac, ip string, vid uint) error {
	// TODO(system): write a dnsmasq `dhcp-host=` reservation line for mac and reload the server.
	slog.InfoContext(ctx, "mock dhcp: set reservation", "mac", mac, "ip", ip, "vid", vid)
	return nil
}

// RemoveReservation is a no-op beyond logging.
func (m *DHCPManager) RemoveReservation(ctx context.Context, mac string) error {
	// TODO(system): remove the dnsmasq `dhcp-host=` line for mac and reload the server.
	slog.InfoContext(ctx, "mock dhcp: remove reservation", "mac", mac)
	return nil
}

// ActiveLeases returns one plausible synthetic lease.
//
// system.Lease is deliberately distinct from models.IPLease: this is meant to represent the DHCP
// server's own view, which a real implementation would reconcile against the database. The mock
// has no such view to report, so it returns a static example instead.
func (m *DHCPManager) ActiveLeases(ctx context.Context) ([]system.Lease, error) {
	// TODO(system): parse dnsmasq's lease file (/var/lib/misc/dnsmasq.leases) for the real table.
	now := time.Now().UTC()
	return []system.Lease{
		{
			MAC:       "001a2bdeadbe",
			IPAddress: "10.0.10.42",
			VLANID:    10,
			Hostname:  "living-room-laptop",
			Starts:    now.Add(-6 * time.Hour),
			Ends:      now.Add(18 * time.Hour),
			IsStatic:  false,
		},
	}, nil
}
