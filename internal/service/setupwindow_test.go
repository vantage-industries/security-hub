package service_test

import (
	"context"
	"strconv"
	"testing"
	"time"

	"gorm.io/gorm"

	"security-hub/internal/models"
	"security-hub/internal/repository"
	"security-hub/internal/service"
	"security-hub/internal/system/mock"
)

// setupWindowFixture is enrollFixture plus the reconciler handle, because arming happens there
// rather than in the enrolment transaction.
func setupWindowFixture(t *testing.T) (*gorm.DB, *service.DeviceService, *service.FirewallReconciler) {
	t.Helper()

	db := newServiceDB(t)
	seedTopology(t, db)

	settings := models.WiFiSettings{
		ID: models.WiFiSettingsID, SSID: "VantageOS-Setup", SecurityMode: "wpa2_wpa3_mixed",
		PMFEnabled: true, MinPSKEntropy: 20, Channel: 6, Band: "dual",
	}
	if err := db.Create(&settings).Error; err != nil {
		t.Fatalf("seed wifi settings: %v", err)
	}

	deps := newDeps(t, db)
	deps.Hostapd = mock.NewHostapdManager(db)
	rec := startReconciler(t, deps)
	return db, service.NewDeviceService(deps, rec), rec
}

// observeLease writes the lease the DeviceObserver would write when a station takes an address,
// which is the event the setup window waits for.
func observeLease(t *testing.T, db *gorm.DB, deviceID, ip string) {
	t.Helper()
	lease := models.IPLease{
		DeviceID: deviceID, MAC: "aabbccddee01", IPAddress: ip,
		VLANID: models.VLANQuarantine, IsCurrent: true, LeaseStart: time.Now().UTC(),
	}
	if err := repository.CreateLease(db, &lease); err != nil {
		t.Fatalf("record lease: %v", err)
	}
}

// windowRules returns the device's live timed grants.
func windowRules(t *testing.T, db *gorm.DB, deviceID string) []models.FirewallRule {
	t.Helper()
	var rules []models.FirewallRule
	if err := db.Where("device_id = ? AND expires_at IS NOT NULL AND enabled = ?", deviceID, true).
		Order("id asc").Find(&rules).Error; err != nil {
		t.Fatalf("load window rules: %v", err)
	}
	return rules
}

// awaitWindowRules polls until the device has want rules or the deadline passes.
func awaitWindowRules(t *testing.T, db *gorm.DB, rec *service.FirewallReconciler, deviceID string, want int) []models.FirewallRule {
	t.Helper()
	deadline := time.Now().Add(testTimeout)
	for time.Now().Before(deadline) {
		rec.Kick()
		if rules := windowRules(t, db, deviceID); len(rules) == want {
			return rules
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("device %s has %d window rules, want %d", deviceID, len(windowRules(t, db, deviceID)), want)
	return nil
}

// TestSetupWindowWaitsForTheDeviceToConnect is the whole reason arming does not happen in the
// enrolment transaction. At enrolment the device has no MAC, no association and no lease, so
// there is no address a device-scoped rule could match — and the clock would be spent on the
// walk to the hardware rather than on the pairing it exists for.
func TestSetupWindowWaitsForTheDeviceToConnect(t *testing.T) {
	db, svc, rec := setupWindowFixture(t)

	cred, err := svc.Enroll(context.Background(), service.EnrollRequest{
		DisplayName: "tapo c200", NeedsInternetForSetup: true, Actor: testActor(),
	})
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}

	// Several reconciler passes with no lease in sight.
	for i := 0; i < 3; i++ {
		rec.Kick()
		time.Sleep(20 * time.Millisecond)
	}
	if rules := windowRules(t, db, cred.Device.ID); len(rules) != 0 {
		t.Fatalf("a window was granted before the device connected: %+v", rules)
	}

	var device models.Device
	if err := db.First(&device, "id = ?", cred.Device.ID).Error; err != nil {
		t.Fatalf("load device: %v", err)
	}
	if !device.SetupWindowRequested {
		t.Error("the enrolment did not record that a setup window was asked for")
	}
	if device.SetupWindowArmedAt != nil {
		t.Error("the window is marked armed although no rule was written")
	}
}

// TestSetupWindowArmsOnFirstLease: the grant appears once the device has taken an address, and
// carries that address rather than one allocated ahead of it.
func TestSetupWindowArmsOnFirstLease(t *testing.T) {
	db, svc, rec := setupWindowFixture(t)

	cred, err := svc.Enroll(context.Background(), service.EnrollRequest{
		DisplayName: "tapo c200", NeedsInternetForSetup: true, Actor: testActor(),
	})
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	observeLease(t, db, cred.Device.ID, "192.168.5.42")

	rules := awaitWindowRules(t, db, rec, cred.Device.ID, 4)

	for _, r := range rules {
		if r.DstIP != "192.168.5.42" {
			t.Errorf("rule %d matches %q, not the address the device actually holds", r.ID, r.DstIP)
		}
		if r.DstZone != "internet" {
			t.Errorf("rule %d has DstZone %q; a window with no destination accepts every "+
				"segment too", r.ID, r.DstZone)
		}
		if r.ExpiresAt == nil {
			t.Errorf("rule %d never lapses", r.ID)
		}
		if r.Priority != service.PriorityInternetWindow {
			t.Errorf("rule %d has priority %d; outside the exception band it renders below the "+
				"profile drop it excepts and does nothing", r.ID, r.Priority)
		}
	}

	// The grant is narrow on purpose: name resolution, a clock and HTTPS. 853 in particular is
	// absent so DoT cannot be used to route around the hub's resolver.
	got := map[string]bool{}
	for _, r := range rules {
		got[r.Protocol+"/"+strconv.Itoa(*r.DstPort)] = true
	}
	for _, want := range []string{"udp/53", "tcp/53", "udp/123", "tcp/443"} {
		if !got[want] {
			t.Errorf("setup window is missing %s", want)
		}
	}
	if got["tcp/853"] || got["udp/853"] {
		t.Error("the setup window opens DoT, which lets a device bypass DNS observation")
	}
}

// TestSetupWindowIsGrantedOnlyOnce: the stamp is what stops a device from collecting a fresh
// window every time it reconnects. The grant exists to get hardware through first-run setup,
// not to be a standing exemption for anything that keeps rejoining.
func TestSetupWindowIsGrantedOnlyOnce(t *testing.T) {
	db, svc, rec := setupWindowFixture(t)

	cred, err := svc.Enroll(context.Background(), service.EnrollRequest{
		DisplayName: "tapo c200", NeedsInternetForSetup: true, Actor: testActor(),
	})
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	observeLease(t, db, cred.Device.ID, "192.168.5.42")
	awaitWindowRules(t, db, rec, cred.Device.ID, 4)

	for i := 0; i < 5; i++ {
		rec.Kick()
		time.Sleep(20 * time.Millisecond)
	}
	if rules := windowRules(t, db, cred.Device.ID); len(rules) != 4 {
		t.Fatalf("repeated passes granted %d rules, want the original 4", len(rules))
	}
}

// TestEnrollWithoutTheFlagGrantsNothing is the control: quarantine-first is the default, and a
// device that never asked for internet must not be handed any.
func TestEnrollWithoutTheFlagGrantsNothing(t *testing.T) {
	db, svc, rec := setupWindowFixture(t)

	cred, err := svc.Enroll(context.Background(), service.EnrollRequest{
		DisplayName: "aqara u200", Actor: testActor(),
	})
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	observeLease(t, db, cred.Device.ID, "192.168.5.43")

	for i := 0; i < 5; i++ {
		rec.Kick()
		time.Sleep(20 * time.Millisecond)
	}
	if rules := windowRules(t, db, cred.Device.ID); len(rules) != 0 {
		t.Fatalf("a device that asked for nothing was granted internet: %+v", rules)
	}
}

// TestRotatePSKReArmsTheSetupWindow: re-pairing factory-reset hardware has the same first-run
// need as a new device, so the flag must clear a previous arming rather than be ignored.
func TestRotatePSKReArmsTheSetupWindow(t *testing.T) {
	db, svc, rec := setupWindowFixture(t)

	cred, err := svc.Enroll(context.Background(), service.EnrollRequest{
		DisplayName: "tapo c200", NeedsInternetForSetup: true, Actor: testActor(),
	})
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	observeLease(t, db, cred.Device.ID, "192.168.5.42")
	first := awaitWindowRules(t, db, rec, cred.Device.ID, 4)

	// The first window lapses.
	if err := db.Model(&models.FirewallRule{}).
		Where("device_id = ?", cred.Device.ID).
		Update("enabled", false).Error; err != nil {
		t.Fatalf("expire first window: %v", err)
	}

	if _, err := svc.RotatePSK(context.Background(), service.RotatePSKRequest{
		DeviceID: cred.Device.ID, NeedsInternetForSetup: true, Actor: testActor(),
	}); err != nil {
		t.Fatalf("RotatePSK: %v", err)
	}

	second := awaitWindowRules(t, db, rec, cred.Device.ID, 4)
	if second[0].ID == first[0].ID {
		t.Error("rotation reported the original rules rather than granting a fresh window")
	}
}
