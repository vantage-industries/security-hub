package service_test

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"security-hub/internal/auth"
	"security-hub/internal/database"
	"security-hub/internal/models"
	"security-hub/internal/repository"
	"security-hub/internal/service"
	"security-hub/internal/system"
	"security-hub/internal/system/mock"
)

// CLAUDE.md 13.10 requires the reclassification flow to change the VLAN, close the old lease,
// create a new one, materialise firewall rules and write an audit entry — all observable
// afterwards. Every test here runs under a deadline: the flow spans four repositories and two
// system calls inside one transaction on a single connection, so its characteristic failure is a
// hang, not a wrong answer (DECISIONS.md A38/A38b).

const testTimeout = 5 * time.Second

func newServiceDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := database.Open(filepath.Join(t.TempDir(), "svc.db"), logger.Discard)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = database.Close(db) })
	if err := database.Migrate(db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db
}

func newDeps(t *testing.T, db *gorm.DB) service.Deps {
	t.Helper()
	return service.Deps{
		DB:       db,
		Audit:    auth.NewAppender(),
		Hostapd:  mock.NewHostapdManager(),
		Firewall: mock.NewFirewallRenderer(db),
		DHCP:     mock.NewDHCPManager(),
		Ipset:    mock.NewIpsetManager(),
		OUI:      mock.NewOUIResolver(db),
	}
}

// seedTopology creates the quarantine and IoT VLANs, a profile with rules on the IoT VLAN, and one
// device sitting in quarantine holding a lease — the exact starting state onboarding faces.
func seedTopology(t *testing.T, db *gorm.DB) models.Device {
	t.Helper()

	profile := models.PolicyProfile{
		Name: "iot_strict", IsBuiltin: true,
		Rules: []models.PolicyRule{
			{Priority: 10, Direction: models.DirectionEgress, DstZone: "internet", Action: models.ActionDrop},
			{Priority: 20, Direction: models.DirectionInterVLAN, DstZone: "any", Action: models.ActionDrop},
			{Priority: 30, Direction: models.DirectionEgress, DstZone: "vlan:60", Protocol: "tcp", Action: models.ActionAccept},
		},
	}
	if err := db.Create(&profile).Error; err != nil {
		t.Fatalf("seed profile: %v", err)
	}

	quarantine := models.VLAN{
		VID: models.VLANQuarantine, Name: "quarantine", DisplayName: "Quarantine",
		SubnetCIDR: "10.0.5.0/24", GatewayIP: "10.0.5.1",
		DHCPPoolStart: "10.0.5.100", DHCPPoolEnd: "10.0.5.200", IsDeployed: true,
	}
	iot := models.VLAN{
		VID: models.VLANIoT, Name: "iot", DisplayName: "IoT",
		SubnetCIDR: "10.0.50.0/24", GatewayIP: "10.0.50.1",
		DHCPPoolStart: "10.0.50.100", DHCPPoolEnd: "10.0.50.200",
		PolicyProfileID: &profile.ID, IsDeployed: true,
	}
	// VLAN 99 is reserved and must never accept a device (CLAUDE.md 1).
	management := models.VLAN{
		VID: models.VLANManagement, Name: "management", DisplayName: "Management",
		SubnetCIDR: "10.0.99.0/24", GatewayIP: "10.0.99.1", IsDeployed: false,
	}
	for _, v := range []models.VLAN{quarantine, iot, management} {
		if err := db.Create(&v).Error; err != nil {
			t.Fatalf("seed vlan %d: %v", v.VID, err)
		}
	}

	pskID := "psk-tapo-p100"
	device := models.Device{
		PSKID: &pskID, DisplayName: "", VendorName: "TP-Link", ModelName: "P100",
		VLANID: models.VLANQuarantine, Classification: models.ClassQuarantine,
		ClassifiedBy: models.ByUser, OnboardingState: models.OnboardingPending,
		FirstSeen: time.Now().UTC().Add(-time.Hour), IsActive: true,
	}
	if err := db.Create(&device).Error; err != nil {
		t.Fatalf("seed device: %v", err)
	}

	mac := models.DeviceMAC{
		DeviceID: device.ID, MAC: "5ce931aabbcc", OUIVendor: "TP-Link",
		FirstSeen: time.Now().UTC().Add(-time.Hour),
	}
	if err := db.Create(&mac).Error; err != nil {
		t.Fatalf("seed mac: %v", err)
	}

	lease := models.IPLease{
		DeviceID: device.ID, MAC: mac.MAC, IPAddress: "10.0.5.100",
		VLANID: models.VLANQuarantine, IsCurrent: true, LeaseStart: time.Now().UTC().Add(-time.Hour),
	}
	if err := db.Create(&lease).Error; err != nil {
		t.Fatalf("seed lease: %v", err)
	}
	return device
}

func testActor() auth.Actor {
	id := "user-owner"
	return auth.Actor{UserID: &id, Username: "owner", Role: string(models.RoleOwner), IPAddress: "10.0.10.5"}
}

// classifyUnderDeadline runs Classify and fails on a hang rather than letting the suite stall.
func classifyUnderDeadline(t *testing.T, svc *service.ClassificationService, req service.ClassifyRequest) (service.ClassifyResult, error) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	type outcome struct {
		res service.ClassifyResult
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		res, err := svc.Classify(ctx, req)
		done <- outcome{res, err}
	}()

	select {
	case o := <-done:
		return o.res, o.err
	case <-ctx.Done():
		t.Fatal("Classify deadlocked: some step is not using the caller's transaction handle " +
			"(DECISIONS.md A38/A38b)")
		return service.ClassifyResult{}, nil
	}
}

// TestClassifyAppliesAllFiveSteps is CLAUDE.md 13.10 end to end.
func TestClassifyAppliesAllFiveSteps(t *testing.T) {
	db := newServiceDB(t)
	device := seedTopology(t, db)
	svc := service.NewClassificationService(newDeps(t, db))

	name := "Kitchen Plug"
	approved := models.OnboardingApproved
	result, err := classifyUnderDeadline(t, svc, service.ClassifyRequest{
		DeviceID:        device.ID,
		TargetVLANID:    models.VLANIoT,
		By:              models.ByUser,
		Actor:           testActor(),
		DisplayName:     &name,
		OnboardingState: &approved,
		AuditAction:     "onboarding.approve",
	})
	if err != nil {
		t.Fatalf("Classify: %v", err)
	}

	// 1. Device row moved.
	moved, err := repository.GetDevice(db, device.ID)
	if err != nil {
		t.Fatalf("reload device: %v", err)
	}
	if moved.VLANID != models.VLANIoT {
		t.Errorf("VLANID = %d, want %d", moved.VLANID, models.VLANIoT)
	}
	if moved.Classification != models.ClassIoT {
		t.Errorf("Classification = %q, want %q", moved.Classification, models.ClassIoT)
	}
	if moved.ClassifiedAt == nil {
		t.Error("ClassifiedAt was not set")
	}
	if moved.DisplayName != name {
		t.Errorf("DisplayName = %q, want %q", moved.DisplayName, name)
	}
	if moved.OnboardingState != models.OnboardingApproved {
		t.Errorf("OnboardingState = %q, want approved", moved.OnboardingState)
	}

	// 2. Old lease closed, new lease opened in the target VLAN.
	leases, _, err := repository.ListDeviceLeases(db, device.ID, 100, 0)
	if err != nil {
		t.Fatalf("list leases: %v", err)
	}
	var current, closed int
	for _, l := range leases {
		if l.IsCurrent {
			current++
			if l.VLANID != models.VLANIoT {
				t.Errorf("current lease is in VLAN %d, want %d", l.VLANID, models.VLANIoT)
			}
			if !strings.HasPrefix(l.IPAddress, "10.0.50.") {
				t.Errorf("current lease IP %q is not in the IoT subnet", l.IPAddress)
			}
		} else {
			closed++
		}
	}
	if current != 1 {
		t.Errorf("current leases = %d, want exactly 1", current)
	}
	if closed != 1 {
		t.Errorf("closed leases = %d, want the original quarantine lease closed", closed)
	}

	// 3. Firewall rules materialised from the target profile.
	rules, _, err := repository.ListFirewallRules(db,
		repository.FirewallRuleFilter{}, time.Now().UTC(), 100, 0)
	if err != nil {
		t.Fatalf("list rules: %v", err)
	}
	if len(rules) != 3 {
		t.Fatalf("materialised %d rules, want 3", len(rules))
	}
	if result.RulesApplied != 3 {
		t.Errorf("result.RulesApplied = %d, want 3", result.RulesApplied)
	}
	for _, r := range rules {
		if r.Origin != models.OriginProfile {
			t.Errorf("rule %d has origin %q, want profile", r.ID, r.Origin)
		}
		// OriginRef is what makes the deviation report able to diff field by field
		// (DECISIONS.md A19).
		if r.OriginRef == nil {
			t.Errorf("rule %d has no OriginRef back to its template", r.ID)
		}
		if r.VLANID == nil || *r.VLANID != models.VLANIoT {
			t.Errorf("rule %d is not scoped to the target VLAN", r.ID)
		}
	}

	// 4. A firewall generation was recorded.
	if result.Generation < 1 {
		t.Errorf("result.Generation = %d, want >= 1", result.Generation)
	}

	// 5. Audit entry, naming the action and carrying the before/after VLAN.
	entries, _, err := repository.ListAuditLogs(db, repository.AuditFilter{}, 100, 0)
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("audit entries = %d, want 1", len(entries))
	}
	entry := entries[0]
	if entry.Action != "onboarding.approve" {
		t.Errorf("Action = %q, want onboarding.approve", entry.Action)
	}
	if entry.ResourceID != device.ID {
		t.Errorf("ResourceID = %q, want the device ID", entry.ResourceID)
	}
	for _, want := range []string{`"vlan_id"`, `"from":5`, `"to":50`} {
		if !strings.Contains(entry.Details, want) {
			t.Errorf("audit details missing %s: %s", want, entry.Details)
		}
	}
	// The chain must still verify after all of that.
	if err := auth.VerifyChain(context.Background(), db); err != nil {
		t.Errorf("audit chain broken after reclassification: %v", err)
	}
}

// TestClassifyRejectsUndeployedVLAN pins DECISIONS.md A7. VLAN 99 exists, so the foreign key would
// happily accept it — the service must refuse, or a device ends up in a segment that was never
// configured.
func TestClassifyRejectsUndeployedVLAN(t *testing.T) {
	db := newServiceDB(t)
	device := seedTopology(t, db)
	svc := service.NewClassificationService(newDeps(t, db))

	_, err := classifyUnderDeadline(t, svc, service.ClassifyRequest{
		DeviceID: device.ID, TargetVLANID: models.VLANManagement,
		By: models.ByUser, Actor: testActor(),
	})
	if !errors.Is(err, service.ErrVLANNotDeployed) {
		t.Fatalf("got %v, want ErrVLANNotDeployed", err)
	}

	// Nothing may have changed.
	unmoved, _ := repository.GetDevice(db, device.ID)
	if unmoved.VLANID != models.VLANQuarantine {
		t.Errorf("device moved to VLAN %d despite the rejection", unmoved.VLANID)
	}
	assertNoAuditEntries(t, db)
}

func TestClassifyRejectsUnknownVLANAndDevice(t *testing.T) {
	db := newServiceDB(t)
	device := seedTopology(t, db)
	svc := service.NewClassificationService(newDeps(t, db))

	if _, err := classifyUnderDeadline(t, svc, service.ClassifyRequest{
		DeviceID: device.ID, TargetVLANID: 4242, By: models.ByUser, Actor: testActor(),
	}); !errors.Is(err, service.ErrVLANNotFound) {
		t.Errorf("unknown VLAN: got %v, want ErrVLANNotFound", err)
	}

	if _, err := classifyUnderDeadline(t, svc, service.ClassifyRequest{
		DeviceID: "no-such-device", TargetVLANID: models.VLANIoT, By: models.ByUser, Actor: testActor(),
	}); !errors.Is(err, service.ErrDeviceNotFound) {
		t.Errorf("unknown device: got %v, want ErrDeviceNotFound", err)
	}
}

// TestClassifyRejectsMismatchedClassification stops the classification column drifting away from
// the VLAN it is supposed to describe.
func TestClassifyRejectsMismatchedClassification(t *testing.T) {
	db := newServiceDB(t)
	device := seedTopology(t, db)
	svc := service.NewClassificationService(newDeps(t, db))

	_, err := classifyUnderDeadline(t, svc, service.ClassifyRequest{
		DeviceID: device.ID, TargetVLANID: models.VLANIoT,
		Classification: models.ClassTrusted, // wrong for VLAN 50
		By:             models.ByUser, Actor: testActor(),
	})
	if !errors.Is(err, service.ErrClassMismatch) {
		t.Fatalf("got %v, want ErrClassMismatch", err)
	}
}

// failingHostapd fails AssignVLAN, standing in for an access point that will not accept the change.
type failingHostapd struct{ system.HostapdManager }

func (failingHostapd) AssignVLAN(context.Context, string, uint) error {
	return errors.New("hostapd refused the VLAN assignment")
}

// TestClassifyRollsBackWhenSystemCallFails is the fault injection from the plan. If the AP cannot be
// told about the move, the database must not claim the device moved — a device recorded in a segment
// the AP has never heard of is exactly the inconsistency the single transaction exists to prevent.
func TestClassifyRollsBackWhenSystemCallFails(t *testing.T) {
	db := newServiceDB(t)
	device := seedTopology(t, db)

	deps := newDeps(t, db)
	deps.Hostapd = failingHostapd{deps.Hostapd}
	svc := service.NewClassificationService(deps)

	if _, err := classifyUnderDeadline(t, svc, service.ClassifyRequest{
		DeviceID: device.ID, TargetVLANID: models.VLANIoT,
		By: models.ByUser, Actor: testActor(),
	}); err == nil {
		t.Fatal("expected the failing system call to fail the whole transition")
	}

	unmoved, err := repository.GetDevice(db, device.ID)
	if err != nil {
		t.Fatalf("reload device: %v", err)
	}
	if unmoved.VLANID != models.VLANQuarantine {
		t.Errorf("device is in VLAN %d after a rolled-back move, want %d",
			unmoved.VLANID, models.VLANQuarantine)
	}
	if unmoved.Classification != models.ClassQuarantine {
		t.Errorf("classification changed despite the rollback: %q", unmoved.Classification)
	}

	leases, _, _ := repository.ListDeviceLeases(db, device.ID, 100, 0)
	if len(leases) != 1 || !leases[0].IsCurrent || leases[0].VLANID != models.VLANQuarantine {
		t.Errorf("lease state was not rolled back: %+v", leases)
	}

	rules, _, _ := repository.ListFirewallRules(db, repository.FirewallRuleFilter{}, time.Now().UTC(), 100, 0)
	if len(rules) != 0 {
		t.Errorf("materialised %d firewall rules despite the rollback", len(rules))
	}

	assertNoAuditEntries(t, db)
}

// TestIDSQuarantineUsesTheSameFlow is CLAUDE.md 8's "do not duplicate this logic". The automatic
// path differs only in ClassifiedBy and a null actor.
func TestIDSQuarantineUsesTheSameFlow(t *testing.T) {
	db := newServiceDB(t)
	device := seedTopology(t, db)
	svc := service.NewClassificationService(newDeps(t, db))

	// Admit the device first, then have the IDS pull it back into quarantine.
	if _, err := classifyUnderDeadline(t, svc, service.ClassifyRequest{
		DeviceID: device.ID, TargetVLANID: models.VLANIoT, By: models.ByUser, Actor: testActor(),
	}); err != nil {
		t.Fatalf("initial classify: %v", err)
	}

	if _, err := classifyUnderDeadline(t, svc, service.ClassifyRequest{
		DeviceID:     device.ID,
		TargetVLANID: models.VLANQuarantine,
		By:           models.ByIDSQuarantine,
		Actor:        auth.SystemActor(),
		Reason:       "ET MALWARE suspicious outbound beacon",
	}); err != nil {
		t.Fatalf("ids quarantine: %v", err)
	}

	isolated, _ := repository.GetDevice(db, device.ID)
	if isolated.VLANID != models.VLANQuarantine {
		t.Errorf("VLANID = %d, want quarantine", isolated.VLANID)
	}
	if isolated.ClassifiedBy != models.ByIDSQuarantine {
		t.Errorf("ClassifiedBy = %q, want ids_quarantine", isolated.ClassifiedBy)
	}

	entries, _, _ := repository.ListAuditLogs(db, repository.AuditFilter{}, 100, 0)
	if len(entries) != 2 {
		t.Fatalf("audit entries = %d, want 2", len(entries))
	}
	// Most recent first.
	auto := entries[0]
	if auto.Action != "quarantine.auto" {
		t.Errorf("Action = %q, want quarantine.auto", auto.Action)
	}
	// CLAUDE.md 6.4 records the automatic path with a null actor.
	if auto.ActorUserID != nil {
		t.Errorf("ActorUserID = %v, want nil for an automatic action", *auto.ActorUserID)
	}
	if !strings.Contains(auto.Details, "ET MALWARE") {
		t.Errorf("the triggering reason is missing from the audit details: %s", auto.Details)
	}
}

// TestMaterializePreservesNonProfileRules pins the Origin distinction. A user exception and an
// automatic isolation rule must survive a reclassification; only profile rules are replaced.
func TestMaterializePreservesNonProfileRules(t *testing.T) {
	db := newServiceDB(t)
	device := seedTopology(t, db)
	svc := service.NewClassificationService(newDeps(t, db))

	vid := models.VLANIoT
	userRule := models.FirewallRule{
		Scope: models.ScopeVLAN, VLANID: &vid, Origin: models.OriginUser,
		Priority: 5, Direction: models.DirectionEgress, DstZone: "internet",
		Action: models.ActionAccept, Enabled: true, Comment: "operator exception",
	}
	if err := repository.CreateFirewallRule(db, &userRule); err != nil {
		t.Fatalf("seed user rule: %v", err)
	}

	if _, err := classifyUnderDeadline(t, svc, service.ClassifyRequest{
		DeviceID: device.ID, TargetVLANID: models.VLANIoT, By: models.ByUser, Actor: testActor(),
	}); err != nil {
		t.Fatalf("classify: %v", err)
	}

	origin := models.OriginUser
	surviving, _, err := repository.ListFirewallRules(db,
		repository.FirewallRuleFilter{Origin: &origin}, time.Now().UTC(), 100, 0)
	if err != nil {
		t.Fatalf("list user rules: %v", err)
	}
	if len(surviving) != 1 {
		t.Fatalf("user rules after reclassification = %d, want 1 to survive", len(surviving))
	}
	if surviving[0].Comment != "operator exception" {
		t.Errorf("the surviving rule is not the operator's: %+v", surviving[0])
	}
}

// TestReclassifyTwiceDoesNotDuplicateProfileRules confirms materialisation replaces rather than
// accumulates — otherwise every move would leave another copy of the preset behind.
func TestReclassifyTwiceDoesNotDuplicateProfileRules(t *testing.T) {
	db := newServiceDB(t)
	device := seedTopology(t, db)
	svc := service.NewClassificationService(newDeps(t, db))

	for i := 0; i < 3; i++ {
		if _, err := classifyUnderDeadline(t, svc, service.ClassifyRequest{
			DeviceID: device.ID, TargetVLANID: models.VLANIoT, By: models.ByUser, Actor: testActor(),
		}); err != nil {
			t.Fatalf("classify %d: %v", i, err)
		}
	}

	rules, _, _ := repository.ListFirewallRules(db, repository.FirewallRuleFilter{}, time.Now().UTC(), 100, 0)
	if len(rules) != 3 {
		t.Errorf("profile rules after three reclassifications = %d, want 3", len(rules))
	}
}

// TestLeaseAddressesDoNotCollide confirms the allocator skips addresses already in use, so two
// devices in one segment cannot be handed the same IP — which would make device-scoped firewall
// rules match the wrong host.
func TestLeaseAddressesDoNotCollide(t *testing.T) {
	db := newServiceDB(t)
	first := seedTopology(t, db)
	svc := service.NewClassificationService(newDeps(t, db))

	pskID := "psk-second"
	second := models.Device{
		PSKID: &pskID, VLANID: models.VLANQuarantine, Classification: models.ClassQuarantine,
		ClassifiedBy: models.ByUser, OnboardingState: models.OnboardingPending,
		FirstSeen: time.Now().UTC(), IsActive: true,
	}
	if err := db.Create(&second).Error; err != nil {
		t.Fatalf("seed second device: %v", err)
	}

	seen := make(map[string]string)
	for _, id := range []string{first.ID, second.ID} {
		res, err := classifyUnderDeadline(t, svc, service.ClassifyRequest{
			DeviceID: id, TargetVLANID: models.VLANIoT, By: models.ByUser, Actor: testActor(),
		})
		if err != nil {
			t.Fatalf("classify %s: %v", id, err)
		}
		if other, clash := seen[res.NewLeaseIP]; clash {
			t.Fatalf("devices %s and %s were both given %s", other, id, res.NewLeaseIP)
		}
		seen[res.NewLeaseIP] = id
	}
}

// TestValidateRuleScope pins the invariant CLAUDE.md 5.2 states but SQLite cannot yet enforce.
func TestValidateRuleScope(t *testing.T) {
	vid := uint(models.VLANIoT)
	devID := "device-1"

	valid := models.FirewallRule{
		Scope: models.ScopeVLAN, VLANID: &vid, Origin: models.OriginUser,
		Direction: models.DirectionEgress, Action: models.ActionAccept,
	}
	if err := service.ValidateRuleScope(valid); err != nil {
		t.Errorf("a well-formed vlan rule was rejected: %v", err)
	}

	bad := []struct {
		name string
		rule models.FirewallRule
	}{
		{"vlan scope without vlan_id", models.FirewallRule{
			Scope: models.ScopeVLAN, Origin: models.OriginUser,
			Direction: models.DirectionEgress, Action: models.ActionAccept}},
		{"device scope without device_id", models.FirewallRule{
			Scope: models.ScopeDevice, Origin: models.OriginUser,
			Direction: models.DirectionEgress, Action: models.ActionAccept}},
		{"vlan scope carrying device_id", models.FirewallRule{
			Scope: models.ScopeVLAN, VLANID: &vid, DeviceID: &devID, Origin: models.OriginUser,
			Direction: models.DirectionEgress, Action: models.ActionAccept}},
		{"unknown scope", models.FirewallRule{
			Scope: models.RuleScope("global"), Origin: models.OriginUser,
			Direction: models.DirectionEgress, Action: models.ActionAccept}},
		{"unknown action", models.FirewallRule{
			Scope: models.ScopeVLAN, VLANID: &vid, Origin: models.OriginUser,
			Direction: models.DirectionEgress, Action: models.RuleAction("log")}},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if err := service.ValidateRuleScope(tc.rule); !errors.Is(err, service.ErrInvalidRule) {
				t.Errorf("got %v, want ErrInvalidRule", err)
			}
		})
	}
}

func assertNoAuditEntries(t *testing.T, db *gorm.DB) {
	t.Helper()
	var count int64
	db.Model(&models.AuditLog{}).Count(&count)
	if count != 0 {
		t.Errorf("a failed transition left %d audit entries behind", count)
	}
}

// testSecrets is the shared mock SecretProvider for tests that need session or TOTP keys.
func testSecrets() *mock.SecretProvider {
	return mock.NewSecretProvider("test-device-key-for-service-tests")
}
