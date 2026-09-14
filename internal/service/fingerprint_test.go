package service_test

import (
	"strings"
	"testing"
	"time"

	"security-hub/internal/models"
	"security-hub/internal/repository"
	"security-hub/internal/service"
	"security-hub/internal/system"
	"security-hub/internal/system/mock"
)

const eveTLS = `{"timestamp":"2026-09-15T00:33:41.077985+0200","event_type":"tls","src_ip":"192.168.5.42","dest_ip":"15.188.112.253","dest_port":443,"proto":"TCP","tls":{"sni":"component-ota-eu.allawnos.com","version":"TLS 1.2","ja3":{"hash":"f79b6bad2ad0641e1921aef10262856b","string":"771,4865"},"ja3s":{"hash":"bfc90d56141386ee83b56cda231cccfc"}}}`

const eveHTTP = `{"timestamp":"2026-09-15T00:26:10.780450+0200","event_type":"http","src_ip":"192.168.5.42","dest_ip":"216.58.207.14","dest_port":80,"proto":"TCP","http":{"hostname":"clients2.google.com","http_user_agent":"Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Mobile Safari/537.36"}}`

func TestParseTrafficFingerprints(t *testing.T) {
	tls := service.ParseTrafficFingerprints(system.RawEvent{EventType: "tls", Payload: eveTLS})
	if len(tls) != 1 || tls[0].Source != models.FingerprintTLSJA3 ||
		tls[0].Value != "f79b6bad2ad0641e1921aef10262856b" || tls[0].SrcIP != "192.168.5.42" {
		t.Errorf("tls = %+v, want the client ja3 hash only", tls)
	}

	http := service.ParseTrafficFingerprints(system.RawEvent{EventType: "http", Payload: eveHTTP})
	if len(http) != 1 || http[0].Source != models.FingerprintHTTPUA {
		t.Fatalf("http = %+v, want one user agent", http)
	}

	if got := service.ParseTrafficFingerprints(system.RawEvent{Payload: `{"event_type":"tls","tls":{}}`}); len(got) != 0 {
		t.Errorf("a record with no source address produced %+v", got)
	}
}

func TestScoreFingerprint(t *testing.T) {
	cases := []struct {
		source, value, signature string
		confidence               float64
	}{
		{models.FingerprintDHCPOpt60, "android-dhcp-16", "Android 16", 0.9},
		{models.FingerprintDHCPOpt60, "MSFT 5.0", "Windows", 0.9},
		{models.FingerprintDHCPOpt60, "udhcp 1.36.1", "Embedded Linux (BusyBox udhcpc)", 0.7},
		{models.FingerprintDHCPOpt60, "TP-LINK", "", 0.4},
		{models.FingerprintHTTPUA, "Mozilla/5.0 (Linux; Android 10; K) Chrome/152.0.0.0 Mobile", "Android 10", 0.6},
		{models.FingerprintHTTPUA, "Mozilla/5.0 (SMART-TV; LINUX; Tizen 8.0) AppleWebKit/537.36", "Tizen (Samsung)", 0.7},
		{models.FingerprintHTTPUA, "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)", "iOS", 0.6},
		{models.FingerprintHTTPUA, "Mozilla/5.0 (Windows NT 10.0; Win64; x64)", "Windows NT 10.0", 0.6},
		{models.FingerprintHTTPUA, "curl/8.5.0", "", 0.2},
		{models.FingerprintDHCPOpt55, "1,3,6,15,26,28,51,58,59,43,114,108", "", 0.3},
		{models.FingerprintTLSJA3, "f79b6bad2ad0641e1921aef10262856b", "", 0.3},
	}
	for _, c := range cases {
		got := service.ScoreFingerprint(c.source, c.value)
		if got.Signature != c.signature || got.Confidence != c.confidence {
			t.Errorf("%s %q = %+v, want %q at %.1f", c.source, c.value, got, c.signature, c.confidence)
		}
	}
}

func TestObserverRecordsTrafficFingerprints(t *testing.T) {
	db := newServiceDB(t)
	device := seedTopology(t, db)
	deps := newDeps(t, db)
	suricata := mock.NewSuricataReader()
	deps.Suricata = suricata
	obs := service.NewDeviceObserver(deps, service.ObserverConfig{})

	lease, err := repository.GetCurrentDeviceLease(db, device.ID)
	if err != nil {
		t.Fatalf("current lease: %v", err)
	}
	now := time.Now().UTC()
	outsider := `{"timestamp":"x","event_type":"http","src_ip":"203.0.113.9","http":{"http_user_agent":"scanner"}}`
	suricata.Publish(
		system.RawEvent{Timestamp: now, EventType: "tls", Payload: replaceIP(eveTLS, lease.IPAddress)},
		system.RawEvent{Timestamp: now, EventType: "http", Payload: replaceIP(eveHTTP, lease.IPAddress)},
		system.RawEvent{Timestamp: now, EventType: "http", Payload: outsider},
	)

	first := observe(t, obs)
	if first.FingerprintsRecorded != 2 || first.UnattributedFingerprints != 1 {
		t.Fatalf("first pass = %+v, want two recorded and the outsider unattributed", first)
	}
	if again := observe(t, obs); again.FingerprintsRecorded != 0 {
		t.Errorf("a second pass over the same tail recorded %d fingerprints, want 0", again.FingerprintsRecorded)
	}

	fps, _, err := repository.ListDeviceFingerprints(db, device.ID, 10, 0)
	if err != nil {
		t.Fatalf("list fingerprints: %v", err)
	}
	for _, fp := range fps {
		if fp.Source == models.FingerprintHTTPUA && fp.Confidence != 0.6 {
			t.Errorf("user agent stored at confidence %.2f, want the scored 0.6", fp.Confidence)
		}
	}
}

func replaceIP(payload, ip string) string {
	return strings.Replace(payload, `"src_ip":"192.168.5.42"`, `"src_ip":"`+ip+`"`, 1)
}

func TestRescoreLegacyFingerprints(t *testing.T) {
	db := newServiceDB(t)
	device := seedTopology(t, db)
	legacy := models.DeviceFingerprint{
		DeviceID: device.ID, Source: models.FingerprintDHCPOpt60, Value: "android-dhcp-16",
		Confidence: 1, ObservedAt: time.Now().UTC(),
	}
	if err := db.Create(&legacy).Error; err != nil {
		t.Fatalf("create fingerprint: %v", err)
	}

	if err := service.RescoreLegacyFingerprints(t.Context(), db); err != nil {
		t.Fatalf("rescore: %v", err)
	}

	var got models.DeviceFingerprint
	if err := db.First(&got, legacy.ID).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got.Confidence != 0.9 {
		t.Errorf("confidence = %.2f, want 0.9", got.Confidence)
	}
}
