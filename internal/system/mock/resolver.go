package mock

import (
	"context"
	"time"

	"security-hub/internal/system"
)

// ResolverLogReader is the mock system.ResolverLogReader. It reports nothing.
//
// Unlike the station and lease mocks, there is no database state to derive an answer from:
// queries and DHCP option lists are things a real client emits, and the database records what we
// learned from them rather than anything we could replay. Inventing them would put fabricated
// domains and fingerprints on seeded devices, which then read as observations of hardware nobody
// has connected — and the seed already provides demo rows for the UI to render.
type ResolverLogReader struct{}

func NewResolverLogReader() *ResolverLogReader { return &ResolverLogReader{} }

var _ system.ResolverLogReader = (*ResolverLogReader)(nil)

func (m *ResolverLogReader) Observations(ctx context.Context, since time.Time, limit int) (system.ResolverObservations, error) {
	// TODO(system): read dnsmasq's log-queries/log-dhcp output once this stops being a mock.
	return system.ResolverObservations{}, nil
}
