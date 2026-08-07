// Suricata parsing: systemctl status properties, the --build-info banner and the eve.json
// tail. Untagged on purpose — pure string-in, value-out logic that compiles and tests on the
// macOS development host. Nothing here opens a file or execs a binary; suricata.go does that.
package linux

import (
	"encoding/json"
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

func ParseEveTail(raw []byte, since time.Time, limit int) []system.RawEvent {
	lines := strings.Split(string(raw), "\n")
	if len(lines) > 0 && len(lines[0]) > 0 && lines[0][0] != '{' {
		lines = lines[1:]
	}

	var events []system.RawEvent
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var hdr eveHeader
		if err := json.Unmarshal([]byte(line), &hdr); err != nil {
			continue
		}
		ts, err := time.Parse(eveTimestampLayout, hdr.Timestamp)
		if err != nil {
			if ts, err = time.Parse(time.RFC3339, hdr.Timestamp); err != nil {
				continue
			}
		}
		ts = ts.UTC()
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
