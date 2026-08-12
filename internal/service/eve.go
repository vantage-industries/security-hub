package service

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"

	"security-hub/internal/models"
	"security-hub/internal/system"
)

const rawPayloadLimit = 8 << 10

type eveEvent struct {
	Timestamp string `json:"timestamp"`
	EventType string `json:"event_type"`

	SrcIP    string `json:"src_ip"`
	DestIP   string `json:"dest_ip"`
	DestPort *int   `json:"dest_port"`
	Proto    string `json:"proto"`

	Alert *struct {
		SignatureID *int   `json:"signature_id"`
		Signature   string `json:"signature"`
		Category    string `json:"category"`
		Severity    *int   `json:"severity"`
	} `json:"alert"`

	Anomaly *struct {
		Type  string `json:"type"`
		Event string `json:"event"`
	} `json:"anomaly"`
}

func ParseIDSEvent(event system.RawEvent) (models.Alert, bool) {
	line := strings.TrimSpace(event.Payload)
	if line == "" {
		return models.Alert{}, false
	}

	var rec eveEvent
	if err := json.Unmarshal([]byte(line), &rec); err != nil {
		return models.Alert{}, false
	}

	eventType := rec.EventType
	if eventType == "" {
		eventType = event.EventType
	}

	alert := models.Alert{
		Timestamp: event.Timestamp,
		SrcIP:     rec.SrcIP,
		DstIP:     rec.DestIP,
		DstPort:   rec.DestPort,
		Protocol:  strings.ToLower(rec.Proto),
		EventKey:  eventKey(line),
	}

	switch {
	case eventType == "alert" && rec.Alert != nil:
		alert.EventType = models.EventAlert
		alert.SignatureID = rec.Alert.SignatureID
		alert.Signature = rec.Alert.Signature
		alert.Category = rec.Alert.Category
		alert.Severity = eveSeverity(rec.Alert.Severity)
		if isScanCategory(rec.Alert.Category) {
			alert.EventType = models.EventScan
		}
	case eventType == "anomaly" && rec.Anomaly != nil:
		alert.EventType = models.EventAnomaly
		alert.Signature = rec.Anomaly.Event
		alert.Category = rec.Anomaly.Type
		alert.Severity = models.SeverityInfo
	default:
		return models.Alert{}, false
	}

	alert.RawPayload = line
	if len(alert.RawPayload) > rawPayloadLimit {
		alert.RawPayload = alert.RawPayload[:rawPayloadLimit]
	}
	return alert, true
}

func eveSeverity(priority *int) models.Severity {
	if priority == nil {
		return models.SeverityInfo
	}
	switch *priority {
	case 1:
		return models.SeverityCritical
	case 2:
		return models.SeverityHigh
	case 3:
		return models.SeverityMedium
	case 4:
		return models.SeverityLow
	default:
		return models.SeverityInfo
	}
}

var scanCategories = []string{
	"network scan",
	"network-scan",
	"attempted information leak",
	"attempted-recon",
	"attempted recon",
	"information leak",
}

func isScanCategory(category string) bool {
	lower := strings.ToLower(category)
	for _, c := range scanCategories {
		if strings.Contains(lower, c) {
			return true
		}
	}
	return false
}

func eventKey(line string) *string {
	sum := sha256.Sum256([]byte(line))
	key := hex.EncodeToString(sum[:])
	return &key
}
