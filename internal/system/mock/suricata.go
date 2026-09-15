package mock

import (
	"context"
	"sync"
	"time"

	"security-hub/internal/system"
)

const mockRulesLoaded = 24817

const mockPacketsDecoded = 184023

type SuricataReader struct {
	mu     sync.Mutex
	events []system.RawEvent
	stats  system.IDSStats
}

func NewSuricataReader() *SuricataReader {
	return &SuricataReader{stats: system.IDSStats{
		At:              time.Now().UTC(),
		Available:       true,
		RulesLoaded:     mockRulesLoaded,
		PacketsCaptured: mockPacketsDecoded,
	}}
}

var _ system.SuricataReader = (*SuricataReader)(nil)

func (r *SuricataReader) Publish(events ...system.RawEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, events...)
}

func (r *SuricataReader) SetStats(stats system.IDSStats) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stats = stats
}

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

func (r *SuricataReader) Stats(ctx context.Context) (system.IDSStats, error) {
	// TODO(system): read the newest stats record out of eve.json.
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stats, nil
}
func (r *SuricataReader) RecentEvents(ctx context.Context, since time.Time, limit int) ([]system.RawEvent, error) {
	// TODO(system): tail and parse /var/log/suricata/eve.json, filtering by since and limit.
	r.mu.Lock()
	defer r.mu.Unlock()

	out := make([]system.RawEvent, 0, len(r.events))
	for _, e := range r.events {
		if e.Timestamp.After(since) {
			out = append(out, e)
		}
	}
	if limit > 0 && len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out, nil
}

func (r *SuricataReader) RecentTelemetry(ctx context.Context, since time.Time, limit int) ([]system.RawEvent, error) {
	// TODO(system): tail eve.json for tls and http records.
	r.mu.Lock()
	defer r.mu.Unlock()

	out := make([]system.RawEvent, 0)
	for _, e := range r.events {
		if (e.EventType == "tls" || e.EventType == "http") && e.Timestamp.After(since) {
			out = append(out, e)
		}
	}
	if limit > 0 && len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out, nil
}
