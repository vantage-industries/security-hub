package mock

import (
	"context"
	"fmt"
	"time"

	"security-hub/internal/system"
)

// SuricataReader is the mock system.SuricataReader. It never reads /var/log/suricata/ or parses
// real EVE JSON (CLAUDE.md 2, 14); RecentEvents hands back opaque synthetic payloads, matching the
// contract that real events are opaque too until a later parser exists.
type SuricataReader struct{}

// NewSuricataReader builds a SuricataReader.
func NewSuricataReader() *SuricataReader { return &SuricataReader{} }

var _ system.SuricataReader = (*SuricataReader)(nil)

// Status returns a plausible "everything is fine" service status.
func (r *SuricataReader) Status(ctx context.Context) (system.ServiceStatus, error) {
	// TODO(system): query suricatasc (or systemctl show) for the real running/enabled state and
	// version.
	since := time.Now().UTC().Add(-72 * time.Hour)
	return system.ServiceStatus{
		Name:      "suricata",
		Running:   true,
		Enabled:   true,
		Since:     &since,
		Version:   "7.0.x-mock",
		LastError: "",
	}, nil
}

// RecentEvents returns up to limit synthetic raw events, most recent first. since is accepted for
// interface conformance and to mirror what a real tail-and-filter implementation would take.
func (r *SuricataReader) RecentEvents(ctx context.Context, since time.Time, limit int) ([]system.RawEvent, error) {
	// TODO(system): tail and parse /var/log/suricata/eve.json, filtering by since and limit.
	// Parsing real EVE JSON is out of scope this phase (CLAUDE.md 2, 14); RawEvent exists so a
	// later parser has somewhere to land the opaque payload without touching this interface.
	if limit <= 0 {
		limit = 5
	}
	if limit > 20 {
		limit = 20
	}

	now := time.Now().UTC()
	events := make([]system.RawEvent, 0, limit)
	for i := 0; i < limit; i++ {
		events = append(events, system.RawEvent{
			Timestamp: now.Add(-time.Duration(i) * time.Minute),
			EventType: "alert",
			Payload:   fmt.Sprintf(`{"event_type":"alert","mock":true,"seq":%d}`, i),
		})
	}
	return events, nil
}
