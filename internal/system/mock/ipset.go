package mock

import (
	"context"
	"sort"
	"sync"
	"time"

	"security-hub/internal/system"
)

// IpsetManager is the mock system.IpsetManager. It never shells out to `ipset` (CLAUDE.md 14);
// grants are tracked in an in-memory map so ActiveWindows reports exactly what was granted, with
// expiry honoured the same way a real ipset timeout would honour it.
type IpsetManager struct {
	mu      sync.Mutex
	windows map[string]time.Time // ip -> expiry, mirroring an ipset entry's native timeout
}

// NewIpsetManager builds an IpsetManager with an empty window set.
func NewIpsetManager() *IpsetManager {
	return &IpsetManager{windows: make(map[string]time.Time)}
}

var _ system.IpsetManager = (*IpsetManager)(nil)

// GrantInternetWindow records ip as granted until now+ttl.
func (m *IpsetManager) GrantInternetWindow(ctx context.Context, ip string, ttl time.Duration) error {
	// TODO(system): `ipset add internet_window <ip> timeout <seconds>` (or -exist to refresh).
	m.mu.Lock()
	defer m.mu.Unlock()
	m.windows[ip] = time.Now().UTC().Add(ttl)
	return nil
}

// RevokeInternetWindow removes ip immediately, ahead of its natural expiry.
func (m *IpsetManager) RevokeInternetWindow(ctx context.Context, ip string) error {
	// TODO(system): `ipset del internet_window <ip>`.
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.windows, ip)
	return nil
}

// ActiveWindows returns every grant that has not yet expired, sorted by IP address for
// deterministic output. An entry whose expiry has passed is dropped here rather than returned
// stale — the same thing a real ipset timeout would have already done to the kernel table.
func (m *IpsetManager) ActiveWindows(ctx context.Context) ([]system.Window, error) {
	// TODO(system): `ipset list internet_window` and parse each entry's remaining timeout.
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now().UTC()
	windows := make([]system.Window, 0, len(m.windows))
	for ip, expiresAt := range m.windows {
		if !expiresAt.After(now) {
			delete(m.windows, ip)
			continue
		}
		windows = append(windows, system.Window{IPAddress: ip, ExpiresAt: expiresAt})
	}
	sort.Slice(windows, func(i, j int) bool { return windows[i].IPAddress < windows[j].IPAddress })
	return windows, nil
}
