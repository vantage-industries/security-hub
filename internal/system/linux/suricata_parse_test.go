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
	raw := eveLine("2026-08-05T21:14:02.000001+0000", "anomaly") + "\n" +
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
	raw := eveLine("2026-08-05T21:00:00.000000+0000", "alert") + "\n" +
		eveLine("2026-08-05T21:10:00.000000+0000", "anomaly") + "\n" +
		eveLine("2026-08-05T21:20:00.000000+0000", "alert") + "\n"

	events := ParseEveTail([]byte(raw), time.Time{}, 2)
	if len(events) != 2 {
		t.Fatalf("got %d events, want 2", len(events))
	}
	// Newest last, and the limit trims from the oldest end.
	if events[0].EventType != "anomaly" || events[1].EventType != "alert" {
		t.Errorf("kept [%s, %s], want the newest two [anomaly, alert]",
			events[0].EventType, events[1].EventType)
	}
}

func TestParseEveTailLimitIgnoresTelemetry(t *testing.T) {
	var b strings.Builder
	b.WriteString(eveLine("2026-08-05T21:00:00.000000+0000", "alert") + "\n")
	for i := 0; i < 600; i++ {
		b.WriteString(`{"timestamp":"2026-08-05T21:00:01.000000+0000","event_type":"flow","src_ip":"192.168.30.38","flow":{"alerted":false}}` + "\n")
		b.WriteString(`{"timestamp":"2026-08-05T21:00:01.000000+0000","event_type":"dns","dns":{"rrname":"alert.example"}}` + "\n")
	}
	b.WriteString(`{"timestamp":"2026-08-05T21:00:02.000000+0000","event_type":"stats","stats":{"detect":{"alert":609}}}` + "\n")

	events := ParseEveTail([]byte(b.String()), time.Time{}, 500)
	if len(events) != 1 {
		t.Fatalf("got %d events, want only the alert", len(events))
	}
	if events[0].EventType != "alert" {
		t.Errorf("event_type = %q, want alert", events[0].EventType)
	}
}

func TestParseEveTailSkipsUndecodableLines(t *testing.T) {
	raw := eveLine("2026-08-05T21:00:00.000000+0000", "alert") + "\n" +
		"not json at all\n" +
		`{"timestamp":"garbage","event_type":"alert"}` + "\n" +
		`{"timestamp":"2026-08-05T21:05:00Z","event_type":"anomaly"}` + "\n" + // RFC3339 fallback
		eveLine("2026-08-05T21:14:02.123456+0000", "alert")[:40] + "\n" // half-written trailer

	events := ParseEveTail([]byte(raw), time.Time{}, 0)
	if len(events) != 2 {
		t.Fatalf("got %d events, want 2", len(events))
	}
	if events[0].EventType != "alert" || events[1].EventType != "anomaly" {
		t.Errorf("kept [%s, %s], want [alert, anomaly]", events[0].EventType, events[1].EventType)
	}
}

func TestParseEveTailEmpty(t *testing.T) {
	if events := ParseEveTail(nil, time.Time{}, 10); len(events) != 0 {
		t.Errorf("nil input should yield no events, got %d", len(events))
	}
}

const eveStatsFixture = `{"timestamp":"2026-08-07T18:22:11.004512+0000","event_type":"stats","stats":{"uptime":86234,"capture":{"kernel_packets":184023,"kernel_drops":17},"decoder":{"pkts":184023,"bytes":98234011},"detect":{"alert":42,"engines":[{"id":0,"last_reload":"2026-08-07T00:00:02.000000+0000","rules_loaded":24817,"rules_failed":3}]}}}`

func TestParseEveStatsReadsTheEngineCounters(t *testing.T) {
	stats := ParseEveStats([]byte(eveStatsFixture))
	if !stats.Available {
		t.Fatal("a stats record was present but reported unavailable")
	}
	if stats.RulesLoaded != 24817 {
		t.Errorf("rules_loaded = %d, want 24817", stats.RulesLoaded)
	}
	if stats.RulesFailed != 3 {
		t.Errorf("rules_failed = %d, want 3", stats.RulesFailed)
	}
	if stats.Alerts != 42 {
		t.Errorf("alerts = %d, want 42", stats.Alerts)
	}
	if stats.PacketsCaptured != 184023 || stats.PacketsDropped != 17 {
		t.Errorf("capture = %d packets, %d drops", stats.PacketsCaptured, stats.PacketsDropped)
	}
	if stats.Uptime != 86234*time.Second {
		t.Errorf("uptime = %v", stats.Uptime)
	}
}

func TestParseEveStatsDistinguishesZeroRulesFromNoRecord(t *testing.T) {
	zero := `{"timestamp":"2026-08-07T18:22:11.004512+0000","event_type":"stats","stats":{"uptime":12,"detect":{"alert":0,"engines":[{"id":0,"rules_loaded":0,"rules_failed":0}]}}}`
	stats := ParseEveStats([]byte(zero))
	if !stats.Available {
		t.Error("a zero-rules engine reported no stats at all")
	}
	if stats.RulesLoaded != 0 {
		t.Errorf("rules_loaded = %d, want 0", stats.RulesLoaded)
	}

	absent := ParseEveStats([]byte(eveAlertOnlyFixture))
	if absent.Available {
		t.Error("a log with no stats record reported stats as available")
	}
}

const eveAlertOnlyFixture = `{"timestamp":"2026-08-07T18:22:10.000000+0000","event_type":"alert","src_ip":"192.168.50.5","alert":{"signature_id":1,"signature":"x","severity":1}}`

func TestParseEveStatsPrefersTheNewestRecord(t *testing.T) {
	older := `{"timestamp":"2026-08-07T18:00:00.000000+0000","event_type":"stats","stats":{"detect":{"engines":[{"rules_loaded":0}]}}}`
	newer := `{"timestamp":"2026-08-07T18:22:11.000000+0000","event_type":"stats","stats":{"detect":{"engines":[{"rules_loaded":24817}]}}}`

	stats := ParseEveStats([]byte(older + "\n" + newer + "\n"))
	if stats.RulesLoaded != 24817 {
		t.Errorf("rules_loaded = %d, want the newest record's 24817", stats.RulesLoaded)
	}
}

func TestParseEveStatsReadsTheFlatLayout(t *testing.T) {
	flat := `{"timestamp":"2026-08-07T18:22:11.000000+0000","event_type":"stats","stats":{"detect":{"rules_loaded":1200,"rules_failed":1}}}`
	stats := ParseEveStats([]byte(flat))
	if stats.RulesLoaded != 1200 || stats.RulesFailed != 1 {
		t.Errorf("flat layout gave %d loaded / %d failed", stats.RulesLoaded, stats.RulesFailed)
	}
}

// The appliance runs the engine on NFQUEUE, where capture.kernel_packets stays zero — that counter
// belongs to AF_PACKET. Reading it would report "0 packets" on an engine inspecting real traffic,
// which is the same silent-zero trap as rules_loaded. decoder.pkts is capture-method independent.
func TestParseEveStatsCountsDecodedPacketsOnNFQUEUE(t *testing.T) {
	nfq := `{"timestamp":"2026-08-13T20:13:51.000000+0000","event_type":"stats","stats":{"uptime":900,"capture":{"kernel_packets":0,"kernel_drops":0},"decoder":{"pkts":184023,"bytes":98234011},"detect":{"alert":0,"engines":[{"rules_loaded":49268,"rules_failed":43}]}}}`

	stats := ParseEveStats([]byte(nfq))
	if stats.PacketsCaptured != 184023 {
		t.Errorf("packets = %d, want decoder.pkts 184023 -- capture.* is empty in NFQ mode",
			stats.PacketsCaptured)
	}
	if stats.RulesLoaded != 49268 || stats.RulesFailed != 43 {
		t.Errorf("rules = %d loaded / %d failed", stats.RulesLoaded, stats.RulesFailed)
	}
}

// af-packet deployments still report through capture.kernel_packets, so the fallback has to hold.
func TestParseEveStatsFallsBackToCaptureCounters(t *testing.T) {
	afpacket := `{"timestamp":"2026-08-13T20:13:51.000000+0000","event_type":"stats","stats":{"capture":{"kernel_packets":4242,"kernel_drops":7},"detect":{"engines":[{"rules_loaded":10}]}}}`

	stats := ParseEveStats([]byte(afpacket))
	if stats.PacketsCaptured != 4242 || stats.PacketsDropped != 7 {
		t.Errorf("packets = %d, drops = %d; want 4242/7", stats.PacketsCaptured, stats.PacketsDropped)
	}
}

func TestParseEveTelemetryKeepsOnlyTLSAndHTTP(t *testing.T) {
	raw := eveLine("2026-09-15T00:33:41.000000+0200", "tls") + "\n" +
		eveLine("2026-09-15T00:33:42.000000+0200", "alert") + "\n" +
		eveLine("2026-09-15T00:33:43.000000+0200", "flow") + "\n" +
		eveLine("2026-09-15T00:33:44.000000+0200", "http") + "\n"

	events := ParseEveTelemetry([]byte(raw), time.Time{}, 0)
	if len(events) != 2 || events[0].EventType != "tls" || events[1].EventType != "http" {
		t.Fatalf("got %+v, want the tls and http records only", events)
	}
	if detections := ParseEveTail([]byte(raw), time.Time{}, 0); len(detections) != 1 {
		t.Errorf("detection tail picked up %d records, want only the alert", len(detections))
	}
}
