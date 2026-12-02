package service_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"

	"security-hub/internal/dto"
	"security-hub/internal/models"
	"security-hub/internal/repository"
	"security-hub/internal/service"
)

func deviceFixture(t *testing.T) (*gorm.DB, *service.DeviceService, models.Device) {
	t.Helper()
	db := newServiceDB(t)
	device := seedTopology(t, db)
	deps := newDeps(t, db)
	return db, service.NewDeviceService(deps, startReconciler(t, deps)), device
}

// TestRotatePSKNeverPersistsTheSecret is the storage discipline for the PSK path. The secret is returned
// to the caller exactly once; only its identifier may reach storage. This scans every text column
// in the database plus the audit trail, because "we didn't write it" is not something a code read
// can establish confidently.
func TestRotatePSKNeverPersistsTheSecret(t *testing.T) {
	db, svc, device := deviceFixture(t)

	cred, err := svc.RotatePSK(context.Background(), service.RotatePSKRequest{DeviceID: device.ID, Actor: testActor()})
	if err != nil {
		t.Fatalf("RotatePSK: %v", err)
	}
	secret := cred.PSK
	if secret == "" {
		t.Fatal("RotatePSK returned an empty secret")
	}

	assertSecretAbsentFromDatabase(t, db, secret)
	// The QR payload embeds the same secret, so it is the same category of data and must not have
	// been stored either.
	if cred.QRPayload != "" {
		assertSecretAbsentFromDatabase(t, db, cred.QRPayload)
	}

	// The identifier, by contrast, must be recorded — otherwise RevokePSK has no argument.
	reloaded, err := repository.GetDevice(db, device.ID)
	if err != nil {
		t.Fatalf("reload device: %v", err)
	}
	if reloaded.PSKID == nil || *reloaded.PSKID == "" {
		t.Fatal("device has no PSK identifier after rotation")
	}
	if *reloaded.PSKID == secret {
		t.Fatal("the PSK identifier is the secret itself")
	}

	psk, err := repository.GetActiveDevicePSK(db, device.ID)
	if err != nil {
		t.Fatalf("no active PSK history row: %v", err)
	}
	if psk.PSKID != *reloaded.PSKID {
		t.Errorf("history row %q does not match the device's current PSK %q", psk.PSKID, *reloaded.PSKID)
	}
}

// assertSecretAbsentFromDatabase greps every text-bearing column of every table for the sentinel.
func assertSecretAbsentFromDatabase(t *testing.T, db *gorm.DB, secret string) {
	t.Helper()

	var tables []string
	if err := db.Raw(
		"SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
	).Scan(&tables).Error; err != nil {
		t.Fatalf("list tables: %v", err)
	}

	for _, table := range tables {
		var rows []map[string]any
		if err := db.Table(table).Find(&rows).Error; err != nil {
			continue // a table with no scannable rows is not a leak
		}
		for i, row := range rows {
			for column, value := range row {
				if s, ok := value.(string); ok && strings.Contains(s, secret) {
					t.Errorf("PSK secret leaked into %s.%s (row %d)", table, column, i)
				}
			}
		}
	}
}

// TestRotatePSKRetiresThePrevious confirms rotation closes out the old identifier rather than
// leaving two live PSKs for one device.
func TestRotatePSKRetiresThePrevious(t *testing.T) {
	db, svc, device := deviceFixture(t)
	ctx := context.Background()

	if _, err := svc.RotatePSK(ctx, service.RotatePSKRequest{DeviceID: device.ID, Actor: testActor()}); err != nil {
		t.Fatalf("first rotation: %v", err)
	}
	first, _ := repository.GetActiveDevicePSK(db, device.ID)

	if _, err := svc.RotatePSK(ctx, service.RotatePSKRequest{DeviceID: device.ID, Actor: testActor()}); err != nil {
		t.Fatalf("second rotation: %v", err)
	}
	second, _ := repository.GetActiveDevicePSK(db, device.ID)

	if first.PSKID == second.PSKID {
		t.Fatal("rotation reused the same PSK identifier")
	}

	var active int64
	db.Model(&models.DevicePSK{}).
		Where("device_id = ? AND status = ?", device.ID, models.PSKActive).
		Count(&active)
	if active != 1 {
		t.Errorf("active PSK rows = %d, want exactly 1", active)
	}
}

// TestRevokePSKLeavesNullNotEmptyString pins a recorded defect. Device.PSKID is unique, and SQLite
// treats NULLs as distinct — a not-null "" would collide on the second revoked device.
func TestRevokePSKLeavesNullNotEmptyString(t *testing.T) {
	db, svc, device := deviceFixture(t)
	ctx := context.Background()

	if _, err := svc.RotatePSK(ctx, service.RotatePSKRequest{DeviceID: device.ID, Actor: testActor()}); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if err := svc.RevokePSK(ctx, device.ID, testActor()); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	reloaded, _ := repository.GetDevice(db, device.ID)
	if reloaded.PSKID != nil {
		t.Errorf("PSKID = %q after revocation, want NULL", *reloaded.PSKID)
	}

	// A second device must be able to reach the same state without colliding.
	other := models.Device{
		VLANID: models.VLANQuarantine, Classification: models.ClassQuarantine,
		ClassifiedBy: models.ByUser, OnboardingState: models.OnboardingPending,
		FirstSeen: time.Now().UTC(), IsActive: true,
	}
	if err := db.Create(&other).Error; err != nil {
		t.Fatalf("create second device with NULL PSKID: %v", err)
	}

	if err := svc.RevokePSK(ctx, other.ID, testActor()); !errors.Is(err, service.ErrNoPSK) {
		t.Errorf("revoking an absent PSK: got %v, want ErrNoPSK", err)
	}
}

// TestGrantInternetWindowShape pins a recorded defect: one device-scoped, user-origin, expiring rule
// matched on the device's current lease address.
func TestGrantInternetWindowShape(t *testing.T) {
	db, svc, device := deviceFixture(t)

	rule, err := svc.GrantInternetWindow(context.Background(), device.ID, 30, testActor())
	if err != nil {
		t.Fatalf("GrantInternetWindow: %v", err)
	}

	if rule.Scope != models.ScopeDevice || rule.DeviceID == nil || *rule.DeviceID != device.ID {
		t.Errorf("rule is not scoped to the device: %+v", rule)
	}
	if rule.Origin != models.OriginUser {
		t.Errorf("Origin = %q, want user — an ids_auto or profile origin would misreport it "+
			"in the deviation view", rule.Origin)
	}
	if rule.ExpiresAt == nil {
		t.Fatal("window rule has no expiry; it would never lapse")
	}
	if rule.DstZone != "internet" {
		t.Errorf("DstZone = %q, want internet", rule.DstZone)
	}

	lease, err := repository.GetCurrentDeviceLease(db, device.ID)
	if err != nil {
		t.Fatalf("current lease: %v", err)
	}
	if rule.DstIP != lease.IPAddress {
		t.Errorf("rule matches %q but the device currently holds %q", rule.DstIP, lease.IPAddress)
	}

	// Revoking must disable it, and the rule must then drop out of the active set.
	if err := svc.RevokeInternetWindow(context.Background(), device.ID, testActor()); err != nil {
		t.Fatalf("RevokeInternetWindow: %v", err)
	}
	active, _, _ := repository.ListFirewallRules(db,
		repository.FirewallRuleFilter{Scope: ptr(models.ScopeDevice)}, time.Now().UTC(), 100, 0)
	if len(active) != 0 {
		t.Errorf("device-scoped rules still active after revocation: %d", len(active))
	}
}

// TestGrantInternetWindowRequiresALease: without a current lease there is no address to match, so
// the grant must be refused rather than silently creating a rule that matches nothing.
func TestGrantInternetWindowRequiresALease(t *testing.T) {
	db, svc, device := deviceFixture(t)

	if err := repository.CloseCurrentLease(db, device.ID); err != nil {
		t.Fatalf("close lease: %v", err)
	}

	_, err := svc.GrantInternetWindow(context.Background(), device.ID, 30, testActor())
	if !errors.Is(err, service.ErrNoActiveLease) {
		t.Errorf("got %v, want ErrNoActiveLease", err)
	}
}

// TestSetStaticIPValidatesSubnetAndCollision. An address outside the subnet is unroutable, and a
// duplicate makes device-scoped firewall rules match the wrong host.
func TestSetStaticIPValidatesSubnetAndCollision(t *testing.T) {
	db, svc, device := deviceFixture(t)
	ctx := context.Background()

	if err := svc.SetStaticIP(ctx, device.ID, "192.168.99.50", testActor()); !errors.Is(err, service.ErrIPOutsideSubnet) {
		t.Errorf("out-of-subnet address: got %v, want ErrIPOutsideSubnet", err)
	}
	if err := svc.SetStaticIP(ctx, device.ID, "not-an-ip", testActor()); !errors.Is(err, service.ErrIPOutsideSubnet) {
		t.Errorf("malformed address: got %v, want ErrIPOutsideSubnet", err)
	}

	if err := svc.SetStaticIP(ctx, device.ID, "192.168.5.120", testActor()); err != nil {
		t.Fatalf("valid in-subnet address: %v", err)
	}
	// The reservation is recorded on the device; the lease keeps the address actually held, since
	// dnsmasq only hands the reserved one over at the next lease.
	reserved, err := repository.GetDevice(db, device.ID)
	if err != nil {
		t.Fatalf("reload device: %v", err)
	}
	if reserved.ReservedIP == nil || *reserved.ReservedIP != "192.168.5.120" {
		t.Errorf("reservation not recorded: %v", reserved.ReservedIP)
	}
	lease, _ := repository.GetCurrentDeviceLease(db, device.ID)
	if lease.IPAddress == "192.168.5.120" {
		t.Error("the lease was rewritten to the reservation; the device has not taken it up yet")
	}

	// A second device holding an address must block a duplicate reservation.
	other := models.Device{
		VLANID: models.VLANQuarantine, Classification: models.ClassQuarantine,
		ClassifiedBy: models.ByUser, OnboardingState: models.OnboardingPending,
		FirstSeen: time.Now().UTC(), IsActive: true,
	}
	if err := db.Create(&other).Error; err != nil {
		t.Fatalf("create second device: %v", err)
	}
	otherLease := models.IPLease{
		DeviceID: other.ID, IPAddress: "192.168.5.130", VLANID: models.VLANQuarantine,
		IsCurrent: true, LeaseStart: time.Now().UTC(),
	}
	if err := db.Create(&otherLease).Error; err != nil {
		t.Fatalf("create second lease: %v", err)
	}

	if err := svc.SetStaticIP(ctx, device.ID, "192.168.5.130", testActor()); !errors.Is(err, service.ErrIPInUse) {
		t.Errorf("duplicate address: got %v, want ErrIPInUse", err)
	}
}

// TestUpdateDoesNotRevertTheSegment is the regression test for the preload-revert defect. GetDevice preloads
// VLAN, so a plain Save would write vlan_id back from the stale association and silently undo a
// reclassification.
func TestUpdateDoesNotRevertTheSegment(t *testing.T) {
	db, svc, device := deviceFixture(t)
	ctx := context.Background()

	classification := newClassifier(t, newDeps(t, db))
	if _, err := classifyUnderDeadline(t, classification, service.ClassifyRequest{
		DeviceID: device.ID, TargetVLANID: models.VLANIoT, By: models.ByUser, Actor: testActor(),
	}); err != nil {
		t.Fatalf("classify: %v", err)
	}

	name := "Renamed After Move"
	if _, err := svc.Update(ctx, device.ID, service.UpdateRequest{
		DisplayName: &name, Actor: testActor(),
	}); err != nil {
		t.Fatalf("Update: %v", err)
	}

	reloaded, _ := repository.GetDevice(db, device.ID)
	if reloaded.VLANID != models.VLANIoT {
		t.Errorf("renaming the device reverted it to VLAN %d; the preloaded association overwrote "+
			"the foreign key", reloaded.VLANID)
	}
	if reloaded.DisplayName != name {
		t.Errorf("DisplayName = %q, want %q", reloaded.DisplayName, name)
	}
}

func TestUpdateVendorAndModel(t *testing.T) {
	db, svc, device := deviceFixture(t)
	ctx := context.Background()

	vendor := "OnePlus"
	model := "12"
	if _, err := svc.Update(ctx, device.ID, service.UpdateRequest{
		VendorName: &vendor, ModelName: &model, Actor: testActor(),
	}); err != nil {
		t.Fatalf("Update: %v", err)
	}

	reloaded, _ := repository.GetDevice(db, device.ID)
	if reloaded.VendorName != vendor {
		t.Errorf("VendorName = %q, want %q", reloaded.VendorName, vendor)
	}
	if reloaded.ModelName != model {
		t.Errorf("ModelName = %q, want %q", reloaded.ModelName, model)
	}
}

// TestDeleteUnwindsEverything: soft delete must not leave a live PSK, an active lease or enabled
// device rules behind, since CASCADE is inert for a soft delete.
func TestDeleteUnwindsEverything(t *testing.T) {
	db, svc, device := deviceFixture(t)
	ctx := context.Background()

	if _, err := svc.RotatePSK(ctx, service.RotatePSKRequest{DeviceID: device.ID, Actor: testActor()}); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if _, err := svc.GrantInternetWindow(ctx, device.ID, 60, testActor()); err != nil {
		t.Fatalf("grant window: %v", err)
	}

	if err := svc.Delete(ctx, device.ID, testActor()); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	if _, err := repository.GetDevice(db, device.ID); !errors.Is(err, repository.ErrNotFound) {
		t.Errorf("device still readable after deletion: %v", err)
	}

	var currentLeases int64
	db.Model(&models.IPLease{}).Where("device_id = ? AND is_current = ?", device.ID, true).Count(&currentLeases)
	if currentLeases != 0 {
		t.Errorf("deleted device still holds %d current leases", currentLeases)
	}

	var enabledRules int64
	db.Model(&models.FirewallRule{}).
		Where("device_id = ? AND enabled = ?", device.ID, true).Count(&enabledRules)
	if enabledRules != 0 {
		t.Errorf("deleted device still has %d enabled firewall rules", enabledRules)
	}

	var activePSKs int64
	db.Model(&models.DevicePSK{}).
		Where("device_id = ? AND status = ?", device.ID, models.PSKActive).Count(&activePSKs)
	if activePSKs != 0 {
		t.Errorf("deleted device still has %d active PSKs; it could reassociate", activePSKs)
	}

	// The MAC must be freed, or the same hardware could never be re-onboarded.
	var macs int64
	db.Model(&models.DeviceMAC{}).Where("device_id = ?", device.ID).Count(&macs)
	if macs != 0 {
		t.Errorf("%d MAC rows survived deletion and would block re-onboarding", macs)
	}
}

func ptr[T any](v T) *T { return &v }

// TestDeviceCarriesItsCurrentAddress. The device representation has to answer "what is this thing's
// IP" without a second round trip, and it has to answer it with the *current* lease: a device that
// has been reclassified keeps its closed leases, and surfacing a stale one would point the operator
// at an address that now belongs to a different device in a different segment.
func TestDeviceCarriesItsCurrentAddress(t *testing.T) {
	db, svc, device := deviceFixture(t)
	ctx := context.Background()

	// A closed lease from a previous segment, more recent than the current one so a query that
	// forgets to filter on is_current would pick it up first.
	stale := models.IPLease{
		DeviceID: device.ID, MAC: "5ce931aabbcc", IPAddress: "192.168.50.42",
		VLANID: models.VLANIoT, IsCurrent: false, LeaseStart: time.Now().UTC(),
	}
	if err := db.Create(&stale).Error; err != nil {
		t.Fatalf("seed stale lease: %v", err)
	}
	// is_current carries `default:true`, and GORM substitutes a column default for any zero-valued
	// field on insert — so the false above has to be re-asserted, or this lease arrives as current.
	if err := db.Model(&stale).Update("is_current", false).Error; err != nil {
		t.Fatalf("close stale lease: %v", err)
	}

	loaded, err := svc.Get(ctx, device.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	view := dto.NewDevice(loaded)

	if view.IPAddress != "192.168.5.100" {
		t.Errorf("IPAddress = %q, want the current lease 192.168.5.100", view.IPAddress)
	}
	if len(view.IPAddresses) != 1 {
		t.Fatalf("IPAddresses = %v, want exactly the current lease", view.IPAddresses)
	}
	if view.IsStaticIP {
		t.Error("IsStaticIP is true for a dynamic lease")
	}

	// The list endpoint has to carry it too — that is where a UI renders the address column.
	devices, _, err := svc.List(ctx, repository.DeviceFilter{}, 50, 0)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(devices) != 1 {
		t.Fatalf("List returned %d devices, want 1", len(devices))
	}
	if got := dto.NewDevice(devices[0]).IPAddress; got != "192.168.5.100" {
		t.Errorf("List IPAddress = %q, want 192.168.5.100", got)
	}

	// A pending reservation is visible as intent without displacing the address in use: the device
	// answers on 192.168.5.100 until dnsmasq hands over 192.168.5.50, and the view says both.
	if err := svc.SetStaticIP(ctx, device.ID, "192.168.5.50", testActor()); err != nil {
		t.Fatalf("set static ip: %v", err)
	}
	reserved, err := svc.Get(ctx, device.ID)
	if err != nil {
		t.Fatalf("get after reservation: %v", err)
	}
	view = dto.NewDevice(reserved)
	if view.IPAddress != "192.168.5.100" {
		t.Errorf("after reservation: IPAddress = %q, want the held 192.168.5.100", view.IPAddress)
	}
	if view.ReservedIP != "192.168.5.50" {
		t.Errorf("after reservation: ReservedIP = %q, want 192.168.5.50", view.ReservedIP)
	}
	if view.IsStaticIP {
		t.Error("IsStaticIP is true while the reservation has not been taken up")
	}
}
