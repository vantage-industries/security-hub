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

// systemdTimestampLayout matches systemd's human-readable timestamp form, e.g.
// "Wed 2026-08-05 21:14:02 UTC". The weekday is present but not verified by time.Parse.
const systemdTimestampLayout = "Mon 2006-01-02 15:04:05 MST"

// eveTimestampLayout matches Suricata's EVE timestamp, e.g. "2026-08-05T21:14:02.123456+0000".
// RFC3339 requires a colon in the offset, so this needs its own layout; RFC3339 is the fallback.
const eveTimestampLayout = "2006-01-02T15:04:05.999999-0700"

// ParseSystemctlShow extracts the running/enabled state and the activation time from the output
// of `systemctl show <unit> --property=ActiveState,UnitFileState,ActiveEnterTimestamp` — plain
// Key=Value lines. The timestamp is best-effort: an inactive unit reports an empty (or "n/a")
// ActiveEnterTimestamp, and an unparseable one degrades to nil rather than failing the probe.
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

// ParseSuricataVersion extracts the bare version from the first line of `suricata --build-info`,
// which reads "This is Suricata version 7.0.6 RELEASE" — returning "7.0.6". An unrecognised
// banner yields the empty string; the status renders without a version rather than with a lie.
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

// eveHeader is the shallow two-field view of an EVE record. Deep EVE parsing is out of scope by
// design (CLAUDE.md §14): the header exists only to honour the since filter and to fill the two
// typed fields on RawEvent. Everything else stays opaque inside Payload.
type eveHeader struct {
	Timestamp string `json:"timestamp"`
	EventType string `json:"event_type"`
}

// ParseEveTail decodes the tail of an eve.json read into RawEvents, newest last.
//
// The read may start mid-record, so a leading line that does not open a JSON object is dropped;
// a leading line that does open one (the read landed on a record boundary, or the whole file was
// read) is kept. Each surviving line is shallow-decoded for its timestamp and event_type only —
// the full raw line goes into Payload untouched. Lines that fail to decode, including a
// half-written trailing record, are skipped. Events at or before since are dropped, and when
// limit is positive at most the newest limit events are returned; a non-positive limit returns
// everything that survived the filter.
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
