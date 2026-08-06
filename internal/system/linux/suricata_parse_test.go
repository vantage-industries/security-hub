package linux

import (
	"strings"
	"testing"
	"time"
)

// systemctlActiveFixture is the exact output of
// `systemctl show suricata --property=ActiveState,UnitFileState,ActiveEnterTimestamp`
// on a running, enabled unit.
const systemctlActiveFixture = `ActiveState=active
UnitFileState=enabled
ActiveEnterTimestamp=Wed 2026-08-05 21:14:02 UTC
`

func TestParseSystemctlShowActive(t *testing.T) {
	active, enabled, since := ParseSystemctlShow(systemctlActiveFixture)
	if !active {
		t.Error("unit should report active")
	}
	if !enabled {
		t.Error("unit should report enabled")
	}
	if since == nil {
		t.Fatal("since should be parsed")
	}
	want := time.Date(2026, 8, 5, 21, 14, 2, 0, time.UTC)
	if !since.Equal(want) {
		t.Errorf("since = %v, want %v", since, want)
	}
}

// systemctlInactiveFixture: a stopped, disabled unit. systemd reports an empty
// ActiveEnterTimestamp for a unit that has never been started this boot.
const systemctlInactiveFixture = `ActiveState=inactive
UnitFileState=disabled
ActiveEnterTimestamp=
`

func TestParseSystemctlShowInactive(t *testing.T) {
	active, enabled, since := ParseSystemctlShow(systemctlInactiveFixture)
	if active {
		t.Error("unit should report inactive")
	}
	if enabled {
		t.Error("unit should report disabled")
	}
	if since != nil {
		t.Errorf("since should be nil for an empty timestamp, got %v", since)
	}
}

func TestParseSystemctlShowUnparseableTimestamp(t *testing.T) {
	active, _, since := ParseSystemctlShow("ActiveState=active\nActiveEnterTimestamp=n/a\n")
	if !active {
		t.Error("active state should still parse")
	}
	if since != nil {
		t.Errorf("an unparseable timestamp should degrade to nil, got %v", since)
	}
}

func TestParseSystemctlShowEmpty(t *testing.T) {
	active, enabled, since := ParseSystemctlShow("")
	if active || enabled || since != nil {
		t.Error("empty output should yield the zero values")
	}
}

func TestParseSuricataVersion(t *testing.T) {
	buildInfo := "This is Suricata version 7.0.6 RELEASE\nFeatures: NFQ PCAP_SET_BUFF AF_PACKET\n"
	if v := ParseSuricataVersion(buildInfo); v != "7.0.6" {
		t.Errorf("version = %q, want %q", v, "7.0.6")
	}
}

func TestParseSuricataVersionUnrecognised(t *testing.T) {
	for _, banner := range []string{"", "garbage output\n", "This is Suricata version \n"} {
		if v := ParseSuricataVersion(banner); v != "" {
			t.Errorf("ParseSuricataVersion(%q) = %q, want empty", banner, v)
		}
	}
}

// eveLine builds one EVE record with the given suricata-style timestamp and type. The extra
// fields stand in for the deep EVE payload the parser must leave opaque.
func eveLine(ts, eventType string) string {
	return `{"timestamp":"` + ts + `","event_type":"` + eventType + `","src_ip":"192.168.5.23","alert":{"signature":"test"}}`
}

func TestParseEveTailDropsLeadingPartialLine(t *testing.T) {
	// The 512 KiB tail read landed mid-record: the first line is the severed remainder of an
	// earlier event and must be dropped, not decoded.
	raw := `_type":"alert","severity":2}` + "\n" +
		eveLine("2026-08-05T21:14:02.123456+0000", "alert") + "\n"

	events := ParseEveTail([]byte(raw), time.Time{}, 0)
	if len(events) != 1 {
		t.Fatalf("got %d events, want 1", len(events))
	}
	if events[0].EventType != "alert" {
		t.Errorf("event_type = %q, want alert", events[0].EventType)
	}
	want := time.Date(2026, 8, 5, 21, 14, 2, 123456000, time.UTC)
	if !events[0].Timestamp.Equal(want) {
		t.Errorf("timestamp = %v, want %v", events[0].Timestamp, want)
	}
	if !strings.Contains(events[0].Payload, `"src_ip":"192.168.5.23"`) {
		t.Error("payload should carry the full raw line untouched")
	}
}

func TestParseEveTailKeepsCompleteFirstLine(t *testing.T) {
	// The whole file fit in the tail read, so the first line is a complete record and stays.
	raw := eveLine("2026-08-05T21:14:02.000001+0000", "dns") + "\n" +
		eveLine("2026-08-05T21:15:02.000001+0000", "alert") + "\n"

	events := ParseEveTail([]byte(raw), time.Time{}, 0)
	if len(events) != 2 {
		t.Fatalf("got %d events, want 2", len(events))
	}
}

func TestParseEveTailSinceCut(t *testing.T) {
	raw := eveLine("2026-08-05T21:00:00.000000+0000", "dns") + "\n" +
		eveLine("2026-08-05T21:30:00.000000+0000", "flow") + "\n" +
		eveLine("2026-08-05T22:00:00.000000+0000", "alert") + "\n"

	since := time.Date(2026, 8, 5, 21, 30, 0, 0, time.UTC)
	events := ParseEveTail([]byte(raw), since, 0)
	// At or before since is dropped: the 21:30:00 event equals since exactly and must go too.
	if len(events) != 1 {
		t.Fatalf("got %d events, want 1", len(events))
	}
	if events[0].EventType != "alert" {
		t.Errorf("surviving event = %q, want alert", events[0].EventType)
	}
}

func TestParseEveTailLimitKeepsNewest(t *testing.T) {
	raw := eveLine("2026-08-05T21:00:00.000000+0000", "dns") + "\n" +
		eveLine("2026-08-05T21:10:00.000000+0000", "flow") + "\n" +
		eveLine("2026-08-05T21:20:00.000000+0000", "alert") + "\n"

	events := ParseEveTail([]byte(raw), time.Time{}, 2)
	if len(events) != 2 {
		t.Fatalf("got %d events, want 2", len(events))
	}
	// Newest last, and the limit trims from the oldest end.
	if events[0].EventType != "flow" || events[1].EventType != "alert" {
		t.Errorf("kept [%s, %s], want the newest two [flow, alert]",
			events[0].EventType, events[1].EventType)
	}
}

func TestParseEveTailSkipsUndecodableLines(t *testing.T) {
	raw := eveLine("2026-08-05T21:00:00.000000+0000", "dns") + "\n" +
		"not json at all\n" +
		`{"timestamp":"garbage","event_type":"alert"}` + "\n" +
		`{"timestamp":"2026-08-05T21:05:00Z","event_type":"tls"}` + "\n" + // RFC3339 fallback
		eveLine("2026-08-05T21:14:02.123456+0000", "alert")[:40] + "\n" // half-written trailer

	events := ParseEveTail([]byte(raw), time.Time{}, 0)
	if len(events) != 2 {
		t.Fatalf("got %d events, want 2", len(events))
	}
	if events[0].EventType != "dns" || events[1].EventType != "tls" {
		t.Errorf("kept [%s, %s], want [dns, tls]", events[0].EventType, events[1].EventType)
	}
}

func TestParseEveTailEmpty(t *testing.T) {
	if events := ParseEveTail(nil, time.Time{}, 10); len(events) != 0 {
		t.Errorf("nil input should yield no events, got %d", len(events))
	}
}
