package service_test

import (
	"strings"
	"testing"
	"time"

	"security-hub/internal/models"
	"security-hub/internal/service"
	"security-hub/internal/system"
)

const eveAlertLine = `{"timestamp":"2026-08-12T10:15:04.123456+0000","flow_id":1829374650192837,` +
	`"in_iface":"NFQUEUE","event_type":"alert","src_ip":"192.168.50.100","src_port":49312,` +
	`"dest_ip":"203.0.113.40","dest_port":8443,"proto":"TCP",` +
	`"alert":{"action":"allowed","gid":1,"signature_id":2027758,"rev":3,` +
	`"signature":"ET MALWARE Observed Malicious SSL Cert","category":"A Network Trojan was detected",` +
	`"severity":1},"app_proto":"tls"}`

func rawEvent(line string) system.RawEvent {
	return system.RawEvent{
		Timestamp: time.Date(2026, 8, 12, 10, 15, 4, 0, time.UTC),
		EventType: "alert",
		Payload:   line,
	}
}

func TestParseIDSEventMapsAnAlert(t *testing.T) {
	alert, ok := service.ParseIDSEvent(rawEvent(eveAlertLine))
	if !ok {
		t.Fatal("a well-formed EVE alert was not recognised as one")
	}

	if alert.EventType != models.EventAlert {
		t.Errorf("event_type = %q, want %q", alert.EventType, models.EventAlert)
	}
	if alert.Severity != models.SeverityCritical {
		t.Errorf("severity = %q, want %q for suricata priority 1", alert.Severity, models.SeverityCritical)
	}
	if alert.SignatureID == nil || *alert.SignatureID != 2027758 {
		t.Errorf("signature_id = %v, want 2027758", alert.SignatureID)
	}
	if alert.Signature != "ET MALWARE Observed Malicious SSL Cert" {
		t.Errorf("signature = %q", alert.Signature)
	}
	if alert.Category != "A Network Trojan was detected" {
		t.Errorf("category = %q", alert.Category)
	}
	if alert.SrcIP != "192.168.50.100" || alert.DstIP != "203.0.113.40" {
		t.Errorf("addresses = %q -> %q", alert.SrcIP, alert.DstIP)
	}
	if alert.DstPort == nil || *alert.DstPort != 8443 {
		t.Errorf("dest_port = %v, want 8443", alert.DstPort)
	}
	if alert.Protocol != "tcp" {
		t.Errorf("protocol = %q, want lowercase tcp", alert.Protocol)
	}
	if alert.DeviceID != nil {
		t.Errorf("the parser attributed the alert to %q; that is the caller's job", *alert.DeviceID)
	}
}

func TestParseIDSEventSkipsNonDetections(t *testing.T) {
	lines := map[string]string{
		"flow":     `{"timestamp":"2026-08-12T10:15:04.000000+0000","event_type":"flow","src_ip":"192.168.50.100"}`,
		"dns":      `{"timestamp":"2026-08-12T10:15:04.000000+0000","event_type":"dns","dns":{"rrname":"example.com"}}`,
		"stats":    `{"timestamp":"2026-08-12T10:15:04.000000+0000","event_type":"stats","stats":{"uptime":10}}`,
		"http":     `{"timestamp":"2026-08-12T10:15:04.000000+0000","event_type":"http","http":{"hostname":"example.com"}}`,
		"garbage":  `not json at all`,
		"empty":    ``,
		"headless": `{"timestamp":"2026-08-12T10:15:04.000000+0000","event_type":"alert"}`,
	}
	for name, line := range lines {
		if _, ok := service.ParseIDSEvent(rawEvent(line)); ok {
			t.Errorf("%s record was recorded as an alert", name)
		}
	}
}

func TestParseIDSEventKeyIsStableAndDistinct(t *testing.T) {
	first, _ := service.ParseIDSEvent(rawEvent(eveAlertLine))
	again, _ := service.ParseIDSEvent(rawEvent(eveAlertLine))
	if first.EventKey == nil || again.EventKey == nil {
		t.Fatal("an ingested alert carries no event key, so nothing dedupes it")
	}
	if *first.EventKey != *again.EventKey {
		t.Error("the same EVE line produced two different keys")
	}

	other := strings.Replace(eveAlertLine, "49312", "49313", 1)
	changed, _ := service.ParseIDSEvent(rawEvent(other))
	if changed.EventKey == nil || *changed.EventKey == *first.EventKey {
		t.Error("two different EVE lines share a key; the second detection would be dropped")
	}
}

func TestParseIDSEventBoundsTheStoredPayload(t *testing.T) {
	padding := strings.Repeat("A", 64<<10)
	line := strings.Replace(eveAlertLine, `"app_proto":"tls"`, `"payload_printable":"`+padding+`"`, 1)

	alert, ok := service.ParseIDSEvent(rawEvent(line))
	if !ok {
		t.Fatal("a large but valid alert was rejected")
	}
	if len(alert.RawPayload) >= len(line) {
		t.Errorf("raw payload was stored whole (%d bytes)", len(alert.RawPayload))
	}
	full, _ := service.ParseIDSEvent(rawEvent(line))
	if *alert.EventKey != *full.EventKey {
		t.Error("the event key depends on the truncated payload rather than the original line")
	}
}

func TestParseIDSEventSeverityLadder(t *testing.T) {
	ladder := map[string]models.Severity{
		"1": models.SeverityCritical,
		"2": models.SeverityHigh,
		"3": models.SeverityMedium,
		"4": models.SeverityLow,
		"9": models.SeverityInfo,
	}
	for priority, want := range ladder {
		line := strings.Replace(eveAlertLine, `"severity":1`, `"severity":`+priority, 1)
		alert, ok := service.ParseIDSEvent(rawEvent(line))
		if !ok {
			t.Fatalf("priority %s was not parsed", priority)
		}
		if alert.Severity != want {
			t.Errorf("priority %s mapped to %q, want %q", priority, alert.Severity, want)
		}
	}
}

func TestParseIDSEventRecordsAnomalies(t *testing.T) {
	line := `{"timestamp":"2026-08-12T10:15:04.000000+0000","event_type":"anomaly",` +
		`"src_ip":"192.168.50.100","dest_ip":"203.0.113.40","proto":"UDP",` +
		`"anomaly":{"type":"decoder","event":"decoder.udp.hlen_invalid"}}`

	alert, ok := service.ParseIDSEvent(system.RawEvent{
		Timestamp: time.Date(2026, 8, 12, 10, 15, 4, 0, time.UTC),
		EventType: "anomaly", Payload: line,
	})
	if !ok {
		t.Fatal("an anomaly record was not recorded")
	}
	if alert.EventType != models.EventAnomaly {
		t.Errorf("event_type = %q, want %q", alert.EventType, models.EventAnomaly)
	}
	if alert.Severity != models.SeverityInfo {
		t.Errorf("severity = %q, want %q", alert.Severity, models.SeverityInfo)
	}
	if alert.Signature != "decoder.udp.hlen_invalid" {
		t.Errorf("signature = %q", alert.Signature)
	}
}

func TestParseIDSEventClassifiesScans(t *testing.T) {
	for _, category := range []string{"Detection of a Network Scan", "Attempted Information Leak"} {
		line := strings.Replace(eveAlertLine,
			`"category":"A Network Trojan was detected"`, `"category":"`+category+`"`, 1)

		alert, ok := service.ParseIDSEvent(rawEvent(line))
		if !ok {
			t.Fatalf("a %q alert was not parsed", category)
		}
		if alert.EventType != models.EventScan {
			t.Errorf("%q mapped to event_type %q, want %q", category, alert.EventType, models.EventScan)
		}
	}
}
