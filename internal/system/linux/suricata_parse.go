// Suricata parsing: systemctl status properties, the --build-info banner and the eve.json
// tail. Untagged on purpose — pure string-in, value-out logic that compiles and tests on the
// macOS development host. Nothing here opens a file or execs a binary; suricata.go does that.
package linux

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	"security-hub/internal/system"
)

const systemdTimestampLayout = "Mon 2006-01-02 15:04:05 MST"

const eveTimestampLayout = "2006-01-02T15:04:05.999999-0700"

func ParseSystemctlShow(output string) (active bool, enabled bool, since *time.Time) {
	for _, line := range strings.Split(output, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch key {
		case "ActiveState":
			active = value == "active"
		case "UnitFileState":
			enabled = value == "enabled"
		case "ActiveEnterTimestamp":
			if ts, err := time.Parse(systemdTimestampLayout, value); err == nil {
				utc := ts.UTC()
				since = &utc
			}
		}
	}
	return active, enabled, since
}

func ParseSuricataVersion(buildInfo string) string {
	firstLine, _, _ := strings.Cut(buildInfo, "\n")
	const marker = " version "
	idx := strings.Index(firstLine, marker)
	if idx < 0 {
		return ""
	}
	fields := strings.Fields(firstLine[idx+len(marker):])
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

type eveHeader struct {
	Timestamp string `json:"timestamp"`
	EventType string `json:"event_type"`
}

type eveStatsRecord struct {
	Timestamp string `json:"timestamp"`
	EventType string `json:"event_type"`
	Stats     struct {
		Uptime  int64 `json:"uptime"`
		Capture struct {
			KernelPackets uint64 `json:"kernel_packets"`
			KernelDrops   uint64 `json:"kernel_drops"`
		} `json:"capture"`
		Decoder struct {
			Pkts uint64 `json:"pkts"`
		} `json:"decoder"`
		Detect struct {
			Alert       uint64 `json:"alert"`
			RulesLoaded int    `json:"rules_loaded"`
			RulesFailed int    `json:"rules_failed"`
			Engines     []struct {
				RulesLoaded int `json:"rules_loaded"`
				RulesFailed int `json:"rules_failed"`
			} `json:"engines"`
		} `json:"detect"`
	} `json:"stats"`
}

func ParseEveStats(raw []byte) system.IDSStats {
	var out system.IDSStats

	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] != '{' || !strings.Contains(line, `"stats"`) {
			continue
		}
		var rec eveStatsRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil || rec.EventType != "stats" {
			continue
		}

		stats := system.IDSStats{
			Available:       true,
			RulesLoaded:     rec.Stats.Detect.RulesLoaded,
			RulesFailed:     rec.Stats.Detect.RulesFailed,
			Alerts:          rec.Stats.Detect.Alert,
			PacketsCaptured: rec.Stats.Decoder.Pkts,
			PacketsDropped:  rec.Stats.Capture.KernelDrops,
			Uptime:          time.Duration(rec.Stats.Uptime) * time.Second,
		}
		if stats.PacketsCaptured == 0 {
			stats.PacketsCaptured = rec.Stats.Capture.KernelPackets
		}
		for _, engine := range rec.Stats.Detect.Engines {
			stats.RulesLoaded += engine.RulesLoaded
			stats.RulesFailed += engine.RulesFailed
		}
		if ts, ok := parseEveTimestamp(rec.Timestamp); ok {
			stats.At = ts
		}
		out = stats
	}
	return out
}

var (
	detectionEventTypes = []string{"alert", "anomaly"}
	telemetryEventTypes = []string{"tls", "http"}
)

func hasEventType(line string, types []string) bool {
	for _, t := range types {
		if strings.Contains(line, `"event_type":"`+t+`"`) {
			return true
		}
	}
	return false
}

func parseEveTimestamp(value string) (time.Time, bool) {
	ts, err := time.Parse(eveTimestampLayout, value)
	if err != nil {
		if ts, err = time.Parse(time.RFC3339, value); err != nil {
			return time.Time{}, false
		}
	}
	return ts.UTC(), true
}

func ParseEveTail(raw []byte, since time.Time, limit int) []system.RawEvent {
	return parseEveTail(raw, since, limit, detectionEventTypes)
}

func ParseEveTelemetry(raw []byte, since time.Time, limit int) []system.RawEvent {
	return parseEveTail(raw, since, limit, telemetryEventTypes)
}

func parseEveTail(raw []byte, since time.Time, limit int, types []string) []system.RawEvent {
	lines := strings.Split(string(raw), "\n")
	if len(lines) > 0 && len(lines[0]) > 0 && lines[0][0] != '{' {
		lines = lines[1:]
	}

	var events []system.RawEvent
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || !hasEventType(line, types) {
			continue
		}
		var hdr eveHeader
		if err := json.Unmarshal([]byte(line), &hdr); err != nil {
			continue
		}
		if !slices.Contains(types, hdr.EventType) {
			continue
		}
		ts, ok := parseEveTimestamp(hdr.Timestamp)
		if !ok {
			continue
		}
		if !ts.After(since) {
			continue
		}
		events = append(events, system.RawEvent{Timestamp: ts, EventType: hdr.EventType, Payload: line})
	}

	if limit > 0 && len(events) > limit {
		events = events[len(events)-limit:]
	}
	return events
}
