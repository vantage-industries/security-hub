package mock

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	"security-hub/internal/system"
)

// InternetWindowManager is the mock system.InternetWindowManager. It never shells out; grants
// are tracked in an in-memory map so ActiveWindows reports exactly what was granted, with
// expiry honoured the way a kernel set's native timeout would honour it.
type InternetWindowManager struct {
	mu      sync.Mutex
	windows map[windowKey]time.Time // (vlan, ip) -> expiry
}

// windowKey mirrors the deployed appliance, which declares one timeout set per segment rather
// than a single global one — the same address in two segments is two grants.
type windowKey struct {
	vid uint
	ip  string
}

func NewInternetWindowManager() *InternetWindowManager {
	return &InternetWindowManager{windows: make(map[windowKey]time.Time)}
}

var _ system.InternetWindowManager = (*InternetWindowManager)(nil)

// GrantInternetWindow records ip as granted in vid until now+ttl. Re-granting refreshes the
// expiry rather than stacking, matching `nft add element`'s replace-on-conflict behaviour.
func (m *InternetWindowManager) GrantInternetWindow(ctx context.Context, vid uint, ip string, ttl time.Duration) error {
	if ttl <= 0 {
		return fmt.Errorf("internet window ttl must be positive, got %s", ttl)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.windows[windowKey{vid, ip}] = time.Now().UTC().Add(ttl)
	return nil
}

// RevokeInternetWindow removes ip from vid immediately, ahead of its natural expiry. Revoking
// a grant that does not exist is not an error: the caller's intent is "this address must not
// have a window", and it already does not.
func (m *InternetWindowManager) RevokeInternetWindow(ctx context.Context, vid uint, ip string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.windows, windowKey{vid, ip})
	return nil
}

// ActiveWindows returns every grant that has not yet expired, sorted for deterministic output.
// An entry past its expiry is dropped here rather than returned stale — the same thing a
// kernel timeout would already have done.
func (m *InternetWindowManager) ActiveWindows(ctx context.Context) ([]system.Window, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now().UTC()
	windows := make([]system.Window, 0, len(m.windows))
	for key, expiresAt := range m.windows {
		if !expiresAt.After(now) {
			delete(m.windows, key)
			continue
		}
		windows = append(windows, system.Window{VLANID: key.vid, IPAddress: key.ip, ExpiresAt: expiresAt})
	}
	sort.Slice(windows, func(i, j int) bool {
		if windows[i].VLANID != windows[j].VLANID {
			return windows[i].VLANID < windows[j].VLANID
		}
		return windows[i].IPAddress < windows[j].IPAddress
	})
	return windows, nil
}
