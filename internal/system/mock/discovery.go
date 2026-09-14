package mock

import (
	"context"
	"sync"
	"time"

	"security-hub/internal/system"
)

type DiscoveryListener struct {
	mu      sync.Mutex
	packets []system.DiscoveryPacket
}

func NewDiscoveryListener() *DiscoveryListener { return &DiscoveryListener{} }

var _ system.DiscoveryListener = (*DiscoveryListener)(nil)

func (m *DiscoveryListener) Publish(packets ...system.DiscoveryPacket) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.packets = append(m.packets, packets...)
}

func (m *DiscoveryListener) RecentAnnouncements(ctx context.Context, since time.Time, limit int) ([]system.DiscoveryPacket, error) {
	// TODO(system): listen for mDNS and SSDP multicast on the segment interfaces.
	m.mu.Lock()
	defer m.mu.Unlock()
	return system.FilterDiscoveryPackets(m.packets, since, limit), nil
}
