package service_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"

	"security-hub/internal/models"
	"security-hub/internal/repository"
	"security-hub/internal/service"
	"security-hub/internal/system"
	"security-hub/internal/system/mock"
)

func idsFixture(t *testing.T, cfg service.IDSConfig) (*gorm.DB, *mock.SuricataReader, *service.IDSObserver, models.Device) {
	t.Helper()

	db := newServiceDB(t)
	device := seedTopology(t, db)

	suricata := mock.NewSuricataReader()
	deps := newDeps(t, db)
	deps.Suricata = suricata

	alerts := service.NewAlertService(deps, newClassifier(t, deps))
	return db, suricata, service.NewIDSObserver(deps, alerts, cfg), device
}

func eveLine(at time.Time, srcIP, dstIP string, priority int, signature string) system.RawEvent {
	payload := fmt.Sprintf(
		`{"timestamp":%q,"flow_id":1,"in_iface":"NFQUEUE","event_type":"alert",`+
			`"src_ip":%q,"src_port":49312,"dest_ip":%q,"dest_port":443,"proto":"TCP",`+
			`"alert":{"action":"allowed","gid":1,"signature_id":2027758,"rev":1,`+
			`"signature":%q,"category":"A Network Trojan was detected","severity":%d}}`,
		at.Format(time.RFC3339Nano), srcIP, dstIP, signature, priority)

	return system.RawEvent{Timestamp: at, EventType: "alert", Payload: payload}
}

func ingestOnce(t *testing.T, ids *service.IDSObserver) service.Ingestion {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	ing, err := ids.IngestOnce(ctx)
	if err != nil {
		t.Fatalf("IngestOnce: %v", err)
	}
	return ing
}

func TestIngestOverAQuietApplianceRecordsNothing(t *testing.T) {
	db, _, ids, _ := idsFixture(t, service.IDSConfig{})

	ing := ingestOnce(t, ids)
	if ing.EventsRead != 0 || ing.AlertsRecorded != 0 {
		t.Errorf("a quiet pass read %d events and recorded %d alerts",
			ing.EventsRead, ing.AlertsRecorded)
	}

	var count int64
	db.Model(&models.Alert{}).Count(&count)
	if count != 0 {
		t.Errorf("%d alerts appeared with no events to produce them", count)
	}
}

func TestIngestAttributesAnAlertToTheLeaseHolder(t *testing.T) {
	db, suricata, ids, device := idsFixture(t, service.IDSConfig{})

	suricata.Publish(eveLine(nowish(), "192.168.5.100", "203.0.113.7", 3, "ET INFO Suspicious TLS"))

	if ing := ingestOnce(t, ids); ing.AlertsRecorded != 1 {
		t.Fatalf("recorded %d alerts, want 1", ing.AlertsRecorded)
	}

	var alert models.Alert
	if err := db.First(&alert).Error; err != nil {
		t.Fatalf("load alert: %v", err)
	}
	if alert.DeviceID == nil || *alert.DeviceID != device.ID {
		t.Errorf("alert attributed to %v, want device %s", alert.DeviceID, device.ID)
	}
	if alert.Severity != models.SeverityMedium {
		t.Errorf("severity = %q, want medium for priority 3", alert.Severity)
	}
}

func TestIngestIsIdempotentAcrossPasses(t *testing.T) {
	db, suricata, ids, _ := idsFixture(t, service.IDSConfig{})

	suricata.Publish(eveLine(nowish(), "192.168.5.100", "203.0.113.7", 3, "ET INFO Suspicious TLS"))

	first := ingestOnce(t, ids)
	second := ingestOnce(t, ids)

	if first.AlertsRecorded != 1 {
		t.Fatalf("first pass recorded %d alerts, want 1", first.AlertsRecorded)
	}
	if second.AlertsRecorded != 0 || second.Duplicates != 1 {
		t.Errorf("second pass recorded %d alerts and %d duplicates; want 0 and 1",
			second.AlertsRecorded, second.Duplicates)
	}

	var count int64
	db.Model(&models.Alert{}).Count(&count)
	if count != 1 {
		t.Errorf("%d alert rows for one detection", count)
	}
}

func TestIngestRecordsUnattributedAlerts(t *testing.T) {
	db, suricata, ids, _ := idsFixture(t, service.IDSConfig{})

	suricata.Publish(eveLine(nowish(), "192.168.5.222", "203.0.113.7", 3, "ET INFO Unknown host"))

	ing := ingestOnce(t, ids)
	if ing.AlertsRecorded != 1 || ing.Unattributed != 1 {
		t.Fatalf("recorded %d alerts (%d unattributed), want 1 and 1",
			ing.AlertsRecorded, ing.Unattributed)
	}

	var alert models.Alert
	if err := db.First(&alert).Error; err != nil {
		t.Fatalf("load alert: %v", err)
	}
	if alert.DeviceID != nil {
		t.Errorf("an alert from an unknown address was attributed to %q", *alert.DeviceID)
	}
}

func TestAutoQuarantineMovesTheSourceDevice(t *testing.T) {
	db, suricata, ids, device := idsFixture(t, service.IDSConfig{
		AutoQuarantine: true, QuarantineSeverity: models.SeverityCritical,
	})

	moveToIoT(t, db, device.ID)

	suricata.Publish(eveLine(nowish(), "192.168.50.100", "203.0.113.7", 1, "ET MALWARE Trojan CnC"))

	ing := ingestOnce(t, ids)
	if ing.Quarantined != 1 {
		t.Fatalf("quarantined %d devices (%d errors), want 1", ing.Quarantined, ing.QuarantineErrs)
	}

	reloaded, err := repository.GetDevice(db, device.ID)
	if err != nil {
		t.Fatalf("reload device: %v", err)
	}
	if reloaded.VLANID != models.VLANQuarantine {
		t.Errorf("device is in VLAN %d, want %d", reloaded.VLANID, models.VLANQuarantine)
	}
	if reloaded.ClassifiedBy != models.ByIDSQuarantine {
		t.Errorf("classified_by = %q, want %q", reloaded.ClassifiedBy, models.ByIDSQuarantine)
	}

	var alert models.Alert
	if err := db.First(&alert).Error; err != nil {
		t.Fatalf("load alert: %v", err)
	}
	if !alert.AutoQuarantined {
		t.Error("the alert that caused the move is not flagged as auto-quarantining, so the UI " +
			"cannot explain why the device moved")
	}

	var entry models.AuditLog
	if err := db.Where("action = ?", "quarantine.auto").First(&entry).Error; err != nil {
		t.Fatalf("no quarantine.auto audit entry: %v", err)
	}
	if entry.ActorUserID != nil {
		t.Errorf("quarantine.auto was attributed to user %q", *entry.ActorUserID)
	}
}

func TestAutoQuarantineSparesTheDestination(t *testing.T) {
	db, suricata, ids, device := idsFixture(t, service.IDSConfig{
		AutoQuarantine: true, QuarantineSeverity: models.SeverityCritical,
	})
	moveToIoT(t, db, device.ID)

	suricata.Publish(eveLine(nowish(), "203.0.113.7", "192.168.50.100", 1, "ET SCAN Inbound exploit"))

	ing := ingestOnce(t, ids)
	if ing.Quarantined != 0 {
		t.Errorf("a device was quarantined for being the destination of an attack")
	}
	if ing.AlertsRecorded != 1 {
		t.Fatalf("recorded %d alerts, want 1", ing.AlertsRecorded)
	}

	var alert models.Alert
	if err := db.First(&alert).Error; err != nil {
		t.Fatalf("load alert: %v", err)
	}
	if alert.DeviceID == nil || *alert.DeviceID != device.ID {
		t.Errorf("an inbound alert was not attributed to the targeted device")
	}

	reloaded, _ := repository.GetDevice(db, device.ID)
	if reloaded.VLANID != models.VLANIoT {
		t.Errorf("the targeted device moved to VLAN %d", reloaded.VLANID)
	}
}

func TestAutoQuarantineRespectsTheThreshold(t *testing.T) {
	db, suricata, ids, device := idsFixture(t, service.IDSConfig{
		AutoQuarantine: true, QuarantineSeverity: models.SeverityCritical,
	})
	moveToIoT(t, db, device.ID)

	suricata.Publish(eveLine(nowish(), "192.168.50.100", "203.0.113.7", 2, "ET INFO Noisy rule"))

	ing := ingestOnce(t, ids)
	if ing.AlertsRecorded != 1 {
		t.Fatalf("recorded %d alerts, want 1", ing.AlertsRecorded)
	}
	if ing.Quarantined != 0 {
		t.Error("a high-severity alert tripped a critical-only threshold")
	}

	reloaded, _ := repository.GetDevice(db, device.ID)
	if reloaded.VLANID != models.VLANIoT {
		t.Errorf("device moved to VLAN %d below the configured threshold", reloaded.VLANID)
	}
}

func TestAutoQuarantineOffRecordsWithoutActing(t *testing.T) {
	db, suricata, ids, device := idsFixture(t, service.IDSConfig{AutoQuarantine: false})
	moveToIoT(t, db, device.ID)

	suricata.Publish(eveLine(nowish(), "192.168.50.100", "203.0.113.7", 1, "ET MALWARE Trojan CnC"))

	ing := ingestOnce(t, ids)
	if ing.AlertsRecorded != 1 {
		t.Fatalf("recorded %d alerts, want 1", ing.AlertsRecorded)
	}
	if ing.Quarantined != 0 {
		t.Error("a device was quarantined with auto-quarantine disabled")
	}

	reloaded, _ := repository.GetDevice(db, device.ID)
	if reloaded.VLANID != models.VLANIoT {
		t.Errorf("device moved to VLAN %d with auto-quarantine disabled", reloaded.VLANID)
	}
}

func TestAutoQuarantineMovesADeviceOnce(t *testing.T) {
	db, suricata, ids, device := idsFixture(t, service.IDSConfig{
		AutoQuarantine: true, QuarantineSeverity: models.SeverityCritical,
	})
	moveToIoT(t, db, device.ID)

	at := nowish()
	for i := 0; i < 50; i++ {
		suricata.Publish(eveLine(at.Add(time.Duration(i)*time.Millisecond),
			"192.168.50.100", "203.0.113.7", 1, fmt.Sprintf("ET MALWARE beacon %d", i)))
	}

	ing := ingestOnce(t, ids)
	if ing.AlertsRecorded != 50 {
		t.Errorf("recorded %d alerts, want 50 — every detection is still a record", ing.AlertsRecorded)
	}
	if ing.Quarantined != 1 {
		t.Errorf("a burst of 50 alerts produced %d quarantine moves, want 1", ing.Quarantined)
	}

	var moves int64
	db.Model(&models.AuditLog{}).Where("action = ?", "quarantine.auto").Count(&moves)
	if moves != 1 {
		t.Errorf("%d quarantine.auto audit entries for one device", moves)
	}
}

func TestIngestNeverStoresAnAlertWithoutARecordedKey(t *testing.T) {
	db, suricata, ids, _ := idsFixture(t, service.IDSConfig{})

	suricata.Publish(eveLine(nowish(), "192.168.5.100", "203.0.113.7", 3, "ET INFO Something"))
	ingestOnce(t, ids)

	var alert models.Alert
	if err := db.First(&alert).Error; err != nil {
		t.Fatalf("load alert: %v", err)
	}
	if alert.EventKey == nil || len(*alert.EventKey) != 64 {
		t.Errorf("event_key = %v, want a 64-character digest", alert.EventKey)
	}
	if strings.Contains(alert.RawPayload, "\n") {
		t.Error("the stored payload spans lines; EVE is one JSON object per line")
	}
}

func moveToIoT(t *testing.T, db *gorm.DB, deviceID string) {
	t.Helper()

	if err := db.Model(&models.Device{}).Where("id = ?", deviceID).Updates(map[string]any{
		"vlan_id":        models.VLANIoT,
		"classification": models.ClassIoT,
	}).Error; err != nil {
		t.Fatalf("move device to iot: %v", err)
	}
	if err := db.Model(&models.IPLease{}).Where("device_id = ?", deviceID).Updates(map[string]any{
		"ip_address": "192.168.50.100",
		"vlan_id":    models.VLANIoT,
	}).Error; err != nil {
		t.Fatalf("move lease to iot: %v", err)
	}
}

func nowish() time.Time { return time.Now().UTC().Add(-time.Second) }
