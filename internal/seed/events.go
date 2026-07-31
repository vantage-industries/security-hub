package seed

import (
	"fmt"
	"time"

	"gorm.io/gorm"

	"security-hub/internal/models"
)

func sig(id int) *int { return &id }

// seedAlerts creates ~30 detection events spread over time, with mixed severities: some
// acknowledged, one marked a false positive, and one linked to the IDS-quarantined device
// (CLAUDE.md 9).
func seedAlerts(tx *gorm.DB, devices map[string]models.Device) error {
	now := time.Now().UTC()
	deviceID := func(key string) *string {
		d, ok := devices[key]
		if !ok {
			return nil
		}
		id := d.ID
		return &id
	}

	type spec struct {
		agoHours     int
		severity     models.Severity
		eventType    string
		signature    string
		signatureID  int
		category     string
		device       string
		srcIP, dstIP string
		dstPort      int
		protocol     string
		acknowledged bool
		falsePos     bool
		autoQuar     bool
	}

	specs := []spec{
		// The alert that caused the automatic quarantine, linked to that device.
		{agoHours: 6, severity: models.SeverityCritical, eventType: models.EventAlert,
			signature: "ET MALWARE Suspicious Outbound Beacon (Periodic)", signatureID: 2027001,
			category: "A Network Trojan was Detected", device: "ids_quarantined",
			srcIP: "10.0.50.104", dstIP: "185.220.101.42", dstPort: 443, protocol: "tcp",
			autoQuar: true},

		{agoHours: 2, severity: models.SeverityHigh, eventType: models.EventScan,
			signature: "ET SCAN Potential SSH Scan", signatureID: 2001219,
			category: "Attempted Information Leak", device: "unknown_1",
			srcIP: "10.0.5.101", dstIP: "10.0.10.104", dstPort: 22, protocol: "tcp"},
		{agoHours: 5, severity: models.SeverityMedium, eventType: models.EventDNSNewDomain,
			signature: "New domain observed for device", category: "Policy Violation",
			device: "xiaomi_vacuum", srcIP: "10.0.30.101", dstIP: "10.0.30.1",
			dstPort: 53, protocol: "udp"},
		{agoHours: 9, severity: models.SeverityLow, eventType: models.EventAnomaly,
			signature: "Unusual outbound volume", category: "Anomaly",
			device: "tapo_c200", srcIP: "10.0.40.101", dstIP: "52.94.236.248",
			dstPort: 443, protocol: "tcp", acknowledged: true},
		{agoHours: 14, severity: models.SeverityHigh, eventType: models.EventAlert,
			signature: "ET POLICY IoT Device Contacting Vendor Cloud", signatureID: 2029050,
			category: "Potential Corporate Privacy Violation", device: "aqara_lock",
			srcIP: "10.0.50.102", dstIP: "47.88.20.11", dstPort: 443, protocol: "tcp"},
		// The false positive: a NAS backup that looks like exfiltration and is not.
		{agoHours: 20, severity: models.SeverityMedium, eventType: models.EventAnomaly,
			signature: "Large outbound transfer", category: "Anomaly", device: "nas",
			srcIP: "10.0.10.104", dstIP: "192.0.2.55", dstPort: 443, protocol: "tcp",
			acknowledged: true, falsePos: true},
		{agoHours: 26, severity: models.SeverityInfo, eventType: models.EventAlert,
			signature: "ET INFO Observed DNS Query to .top TLD", signatureID: 2027865,
			category: "Not Suspicious Traffic", device: "guest_phone",
			srcIP: "10.0.20.101", dstIP: "10.0.20.1", dstPort: 53, protocol: "udp",
			acknowledged: true},
		{agoHours: 33, severity: models.SeverityHigh, eventType: models.EventScan,
			signature: "ET SCAN Nmap Scripting Engine User-Agent", signatureID: 2009358,
			category: "Web Application Attack", device: "unknown_2",
			srcIP: "10.0.5.102", dstIP: "10.0.60.101", dstPort: 8123, protocol: "tcp"},
		{agoHours: 41, severity: models.SeverityCritical, eventType: models.EventAlert,
			signature: "ET EXPLOIT Possible CVE-2021-44228 Attempt", signatureID: 2034647,
			category: "Attempted Administrator Privilege Gain", device: "home_assistant",
			srcIP: "10.0.60.101", dstIP: "198.51.100.9", dstPort: 1389, protocol: "tcp"},
		{agoHours: 50, severity: models.SeverityLow, eventType: models.EventAnomaly,
			signature: "Device active outside usual hours", category: "Anomaly",
			device: "tapo_p100", srcIP: "10.0.50.101", dstIP: "10.0.50.1",
			dstPort: 53, protocol: "udp", acknowledged: true},
	}

	// The list above covers the interesting cases; the rest fill out the volume so pagination and
	// the severity filter have something to work with.
	filler := []struct {
		severity models.Severity
		sigText  string
		device   string
	}{
		{models.SeverityInfo, "ET INFO Session Traversal Utilities for NAT (STUN Binding Request)", "phone_a"},
		{models.SeverityLow, "ET POLICY GNU/Linux APT User-Agent Outbound", "home_assistant"},
		{models.SeverityInfo, "ET INFO HTTP Request to a .xyz domain", "laptop"},
		{models.SeverityMedium, "ET POLICY Cleartext Credentials Observed", "eufy_2k"},
		{models.SeverityLow, "ET INFO NTP Server Response", "tapo_c200"},
		{models.SeverityInfo, "ET INFO mDNS Query", "phone_b"},
		{models.SeverityMedium, "ET POLICY UPnP Discovery Broadcast", "xiaomi_vacuum"},
		{models.SeverityHigh, "ET MALWARE Cryptocurrency Miner Checkin", "unknown_1"},
		{models.SeverityLow, "ET INFO TLS Handshake with Self-Signed Certificate", "nas"},
		{models.SeverityInfo, "ET INFO DHCP Request", "guest_phone"},
		{models.SeverityMedium, "ET SCAN Suspicious Inbound Connection Attempt", "laptop"},
		{models.SeverityLow, "ET POLICY Outdated TLS Version Negotiated", "eufy_2k"},
		{models.SeverityInfo, "ET INFO SSDP Search Request", "home_assistant"},
		{models.SeverityHigh, "ET MALWARE DNS Query to Known Sinkhole", "ids_quarantined"},
		{models.SeverityLow, "ET INFO Observed Certificate Authority", "phone_a"},
		{models.SeverityInfo, "ET INFO QUIC Initial Packet", "phone_b"},
		{models.SeverityMedium, "ET POLICY Telnet Connection Attempt", "unknown_2"},
		{models.SeverityLow, "ET INFO ICMP Echo Request", "tapo_p100"},
		{models.SeverityInfo, "ET INFO ARP Announcement", "aqara_lock"},
		{models.SeverityLow, "ET POLICY Unusual DNS TXT Record Query", "xiaomi_vacuum"},
	}

	var alerts []models.Alert
	for _, s := range specs {
		alert := models.Alert{
			Timestamp: now.Add(-time.Duration(s.agoHours) * time.Hour),
			EventType: s.eventType, Severity: s.severity, Signature: s.signature,
			Category: s.category, DeviceID: deviceID(s.device),
			SrcIP: s.srcIP, DstIP: s.dstIP, Protocol: s.protocol,
			Acknowledged: s.acknowledged, IsFalsePositive: s.falsePos,
			AutoQuarantined: s.autoQuar,
			RawPayload: fmt.Sprintf(
				`{"event_type":%q,"src_ip":%q,"dest_ip":%q,"alert":{"signature":%q}}`,
				s.eventType, s.srcIP, s.dstIP, s.signature),
		}
		if s.signatureID != 0 {
			alert.SignatureID = sig(s.signatureID)
		}
		if s.dstPort != 0 {
			alert.DstPort = port(s.dstPort)
		}
		if s.acknowledged {
			ackedAt := alert.Timestamp.Add(30 * time.Minute)
			alert.AcknowledgedAt = &ackedAt
			// AcknowledgedBy is deliberately nil: no user exists yet, and inventing one would
			// attribute an action to an account that was never created (CLAUDE.md 9).
		}
		alerts = append(alerts, alert)
	}

	for i, f := range filler {
		ts := now.Add(-time.Duration(60+i*7) * time.Hour)
		alerts = append(alerts, models.Alert{
			Timestamp: ts, EventType: models.EventAlert, Severity: f.severity,
			Signature: f.sigText, Category: "Misc activity", DeviceID: deviceID(f.device),
			Protocol:   "tcp",
			RawPayload: fmt.Sprintf(`{"event_type":"alert","alert":{"signature":%q}}`, f.sigText),
		})
	}

	for i := range alerts {
		if err := tx.Create(&alerts[i]).Error; err != nil {
			return fmt.Errorf("seed alert %d: %w", i, err)
		}
	}
	return nil
}

// seedDNSDomains creates ~40 observed domains, a few still flagged as new (CLAUDE.md 9).
func seedDNSDomains(tx *gorm.DB, devices map[string]models.Device) error {
	now := time.Now().UTC()

	type entry struct {
		device  string
		domain  string
		count   int
		isNew   bool
		trusted bool
		blocked bool
	}

	entries := []entry{
		{"tapo_c200", "n-devs.tplinkcloud.com", 412, false, true, false},
		{"tapo_c200", "euw1-api.tplinkra.com", 190, false, true, false},
		{"tapo_c200", "pool.ntp.org", 88, false, true, false},
		{"eufy_2k", "security-app.eufylife.com", 305, false, true, false},
		{"eufy_2k", "api.eufylife.com", 142, false, false, false},
		{"eufy_2k", "analytics.eufylife.com", 64, false, false, true},
		{"tapo_p100", "n-devs.tplinkcloud.com", 220, false, true, false},
		{"tapo_p100", "time.windows.com", 31, false, true, false},
		{"aqara_lock", "aiot-coap.aqara.cn", 178, false, false, false},
		{"aqara_lock", "rpc.aqara.com", 96, false, true, false},
		{"aqara_lock", "telemetry.aqara.cn", 44, false, false, true},
		{"xiaomi_vacuum", "ot.io.mi.com", 501, false, true, false},
		{"xiaomi_vacuum", "de.ot.io.mi.com", 388, false, true, false},
		{"xiaomi_vacuum", "tracking.miui.com", 77, false, false, true},
		{"xiaomi_vacuum", "sdkconfig.ad.xiaomi.com", 52, true, false, false},
		{"phone_a", "www.google.com", 1520, false, true, false},
		{"phone_a", "graph.facebook.com", 640, false, false, false},
		{"phone_a", "api.spotify.com", 410, false, true, false},
		{"phone_a", "push.apple.com", 980, false, true, false},
		{"phone_b", "www.google.com", 1180, false, true, false},
		{"phone_b", "cdn.jsdelivr.net", 220, false, true, false},
		{"phone_b", "telemetry.example-adnet.com", 91, false, false, true},
		{"laptop", "github.com", 730, false, true, false},
		{"laptop", "proxy.golang.org", 285, false, true, false},
		{"laptop", "registry.npmjs.org", 512, false, true, false},
		{"laptop", "update.googleapis.com", 143, false, true, false},
		{"nas", "checkpoint.synology.com", 96, false, true, false},
		{"nas", "update.synology.com", 47, false, true, false},
		{"nas", "quickconnect.to", 12, true, false, false},
		{"guest_phone", "www.instagram.com", 340, false, false, false},
		{"guest_phone", "connectivitycheck.gstatic.com", 88, false, true, false},
		{"home_assistant", "version.home-assistant.io", 210, false, true, false},
		{"home_assistant", "analytics.home-assistant.io", 95, false, false, false},
		{"home_assistant", "brands.home-assistant.io", 64, false, true, false},
		{"home_assistant", "api.github.com", 130, false, true, false},
		{"ids_quarantined", "cdn-static-content.xyz", 47, true, false, true},
		{"ids_quarantined", "185-220-101-42.nip.io", 23, true, false, true},
		{"unknown_1", "device-provision.example.net", 6, true, false, false},
		{"unknown_2", "sensor-cloud.example.org", 4, true, false, false},
		{"tenda_a301", "update.tendacn.com", 18, false, false, false},
	}

	for i, e := range entries {
		device, ok := devices[e.device]
		if !ok {
			continue
		}
		firstSeen := now.Add(-time.Duration(30-i%30) * 24 * time.Hour)
		domain := models.DNSDomain{
			DeviceID: device.ID, Domain: e.domain, QueryCount: e.count,
			FirstSeen: firstSeen, LastSeen: now.Add(-time.Duration(i) * time.Hour),
			IsNew: e.isNew, IsTrusted: e.trusted, IsBlocked: e.blocked,
		}
		if err := tx.Create(&domain).Error; err != nil {
			return fmt.Errorf("seed dns domain %s: %w", e.domain, err)
		}
	}
	return nil
}
