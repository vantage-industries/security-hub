package service_test

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync/atomic"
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

// The spec requires the reclassification flow to change the VLAN, close the old lease,
// create a new one, materialise firewall rules and write an audit entry — all observable
// afterwards. Every test here runs under a deadline: the flow spans four repositories and two
// system calls inside one transaction on a single connection, so its characteristic failure is a
// hang, not a wrong answer.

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
		DB:      db,
		Audit:   auth.NewAppender(),
		Hostapd: mock.NewHostapdManager(db),
		Firewall: mock.NewFirewallRenderer(db, mock.FirewallOptions{
			WANInterface: "eth0", DNSInterception: true,
			ManagementInterfaces:    []string{"tailscale0"},
			ManagementVLANInterface: "br-vlan10", ManagementPorts: []int{22, 443},
		}),
		DHCP:    mock.NewDHCPManager(db),
		Windows: mock.NewInternetWindowManager(),
		OUI:     mock.NewOUIResolver(db),
	}
}

// startReconciler runs a real reconciler with test-sized timings: a fast tick and a 10ms
// backoff so retry paths converge inside the test deadline instead of the production 30s.
func startReconciler(t *testing.T, deps service.Deps) *service.FirewallReconciler {
	t.Helper()
	rec := service.NewFirewallReconciler(deps, service.ReconcilerConfig{
		Wait:     2 * time.Second,
		Interval: 50 * time.Millisecond,
		Backoff:  []time.Duration{10 * time.Millisecond},
	})
	ctx, cancel := context.WithCancel(context.Background())
	if err := rec.Start(ctx); err != nil {
		cancel()
		t.Fatalf("start reconciler: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		stopCtx, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		if err := rec.Stop(stopCtx); err != nil {
			t.Errorf("stop reconciler: %v", err)
		}
	})
	return rec
}

// newClassifier is the common construction: deps, a running reconciler, the service.
func newClassifier(t *testing.T, deps service.Deps) *service.ClassificationService {
	t.Helper()
	return service.NewClassificationService(deps, startReconciler(t, deps))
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
		SubnetCIDR: "192.168.5.0/24", GatewayIP: "192.168.5.1",
		DHCPPoolStart: "192.168.5.100", DHCPPoolEnd: "192.168.5.200", IsDeployed: true,
		InterfaceName: "br-vlan5",
	}
	iot := models.VLAN{
		VID: models.VLANIoT, Name: "iot", DisplayName: "IoT",
		SubnetCIDR: "192.168.50.0/24", GatewayIP: "192.168.50.1",
		DHCPPoolStart: "192.168.50.100", DHCPPoolEnd: "192.168.50.200",
		PolicyProfileID: &profile.ID, IsDeployed: true,
		InterfaceName: "br-vlan50", IDSInspected: true,
	}
	// VLAN 99 is reserved and must never accept a device.
	management := models.VLAN{
		VID: models.VLANManagement, Name: "management", DisplayName: "Management",
		SubnetCIDR: "192.168.99.0/24", GatewayIP: "192.168.99.1", IsDeployed: false,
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
		DeviceID: device.ID, MAC: mac.MAC, IPAddress: "192.168.5.100",
		VLANID: models.VLANQuarantine, IsCurrent: true, LeaseStart: time.Now().UTC().Add(-time.Hour),
	}
	if err := db.Create(&lease).Error; err != nil {
		t.Fatalf("seed lease: %v", err)
	}
	return device
}

func testActor() auth.Actor {
	id := "user-owner"
	return auth.Actor{UserID: &id, Username: "owner", Role: string(models.RoleOwner), IPAddress: "192.168.10.5"}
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
		t.Fatal("Classify deadlocked: some step is not using the caller's transaction handle")
		return service.ClassifyResult{}, nil
	}
}

// TestClassifyAppliesAllFiveSteps exercises the reclassification flow end to end.
func TestClassifyAppliesAllFiveSteps(t *testing.T) {
	db := newServiceDB(t)
	device := seedTopology(t, db)
	svc := newClassifier(t, newDeps(t, db))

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
			if !strings.HasPrefix(l.IPAddress, "192.168.50.") {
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

// TestClassifyRejectsUndeployedVLAN pins a recorded defect. VLAN 99 exists, so the foreign key would
// happily accept it — the service must refuse, or a device ends up in a segment that was never
// configured.
func TestClassifyRejectsUndeployedVLAN(t *testing.T) {
	db := newServiceDB(t)
	device := seedTopology(t, db)
	svc := newClassifier(t, newDeps(t, db))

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
	svc := newClassifier(t, newDeps(t, db))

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
	svc := newClassifier(t, newDeps(t, db))

	_, err := classifyUnderDeadline(t, svc, service.ClassifyRequest{
		DeviceID: device.ID, TargetVLANID: models.VLANIoT,
		Classification: models.ClassTrusted, // wrong for VLAN 50
		By:             models.ByUser, Actor: testActor(),
	})
	if !errors.Is(err, service.ErrClassMismatch) {
		t.Fatalf("got %v, want ErrClassMismatch", err)
	}
}

// flakyHostapd fails AssignVLAN until healed, standing in for an access point that will not
// accept the change — and then starts accepting it, so the retry path can be observed.
type flakyHostapd struct {
	system.HostapdManager
	healed atomic.Bool
}

func (f *flakyHostapd) SyncAssignments(ctx context.Context, assignments []system.PSKAssignment) error {
	if f.healed.Load() {
		return f.HostapdManager.SyncAssignments(ctx, assignments)
	}
	return errors.New("hostapd refused the VLAN assignment")
}

// TestClassifyCommitsIntentWhenHostapdFails is the reconciliation model's defining property,
// replacing the old rollback test whose premise it inverts: a refusing AP no longer aborts the
// move. The database records intent and commits; the failure surfaces as observable drift —
// desired ahead of applied, a named error, an audit record — and the reconciler converges the
// moment the AP recovers. A device recorded in a segment the AP has not yet heard of is now a
// *reported* intermediate state, not an inconsistency.
func TestClassifyCommitsIntentWhenHostapdFails(t *testing.T) {
	db := newServiceDB(t)
	device := seedTopology(t, db)

	deps := newDeps(t, db)
	flaky := &flakyHostapd{HostapdManager: deps.Hostapd}
	deps.Hostapd = flaky
	svc := service.NewClassificationService(deps, startReconciler(t, deps))

	result, err := classifyUnderDeadline(t, svc, service.ClassifyRequest{
		DeviceID: device.ID, TargetVLANID: models.VLANIoT,
		By: models.ByUser, Actor: testActor(),
	})
	if err != nil {
		t.Fatalf("Classify must commit the intent even when the AP refuses: %v", err)
	}

	// The move itself committed.
	moved, err := repository.GetDevice(db, device.ID)
	if err != nil {
		t.Fatalf("reload device: %v", err)
	}
	if moved.VLANID != models.VLANIoT {
		t.Errorf("device is in VLAN %d, want the committed intent %d", moved.VLANID, models.VLANIoT)
	}

	// The failure is reported, not swallowed.
	if result.Sync.Status != service.SyncFailed {
		t.Fatalf("Sync.Status = %q, want failed", result.Sync.Status)
	}
	if !strings.Contains(result.Sync.Error, "hostapd") {
		t.Errorf("Sync.Error = %q, want the hostapd phase named", result.Sync.Error)
	}
	state, err := repository.GetFirewallState(db)
	if err != nil {
		t.Fatalf("load firewall state: %v", err)
	}
	if state.InSync() {
		t.Error("drift must be recorded while the AP refuses")
	}
	if !strings.Contains(state.LastError, "hostapd") {
		t.Errorf("LastError = %q, want the hostapd phase named", state.LastError)
	}

	// Exactly one failure record for this target — retries must not flood the chain.
	failures := auditEntriesByAction(t, db, "firewall.apply_result")
	if len(failures) != 1 || failures[0].Result != models.AuditFailure {
		t.Fatalf("apply_result entries = %+v, want exactly one failure", failures)
	}
	if failures[0].ActorUserID != nil {
		t.Error("the reconciler acts as the system, its audit entries carry no actor")
	}

	// Heal the AP; the backoff/tick converges without any new intent.
	flaky.healed.Store(true)
	deadline := time.Now().Add(testTimeout)
	for {
		state, err = repository.GetFirewallState(db)
		if err != nil {
			t.Fatalf("load firewall state: %v", err)
		}
		if state.InSync() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("reconciler did not converge after the AP recovered: %+v", state)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if state.LastError != "" {
		t.Errorf("LastError = %q after convergence, want empty", state.LastError)
	}
	if state.AppliedGeneration < result.Generation {
		t.Errorf("applied %d < desired %d after convergence", state.AppliedGeneration, result.Generation)
	}

	// The recovery is marked, and the chain still verifies.
	results := auditEntriesByAction(t, db, "firewall.apply_result")
	var successes int
	for _, e := range results {
		if e.Result == models.AuditSuccess {
			successes++
		}
	}
	if successes != 1 {
		t.Errorf("recovery success markers = %d, want exactly 1", successes)
	}
	if err := auth.VerifyChain(context.Background(), db); err != nil {
		t.Errorf("audit chain broken: %v", err)
	}
}

func auditEntriesByAction(t *testing.T, db *gorm.DB, action string) []models.AuditLog {
	t.Helper()
	entries, _, err := repository.ListAuditLogs(db, repository.AuditFilter{Action: action}, 100, 0)
	if err != nil {
		t.Fatalf("list audit for %s: %v", action, err)
	}
	return entries
}

// TestIDSQuarantineUsesTheSameFlow is the "do not duplicate this logic". The automatic
// path differs only in ClassifiedBy and a null actor.
func TestIDSQuarantineUsesTheSameFlow(t *testing.T) {
	db := newServiceDB(t)
	device := seedTopology(t, db)
	svc := newClassifier(t, newDeps(t, db))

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
	// The automatic path is recorded with a null actor.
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
	svc := newClassifier(t, newDeps(t, db))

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
	svc := newClassifier(t, newDeps(t, db))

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
	svc := newClassifier(t, newDeps(t, db))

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

// TestValidateRuleScope pins the invariant the spec states but SQLite cannot yet enforce.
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

func TestClassifyDropsAReservationFromTheOldSegment(t *testing.T) {
	db := newServiceDB(t)
	device := seedTopology(t, db)
	svc := newClassifier(t, newDeps(t, db))

	if err := repository.SetReservedIP(db, device.ID, "192.168.5.77", false); err != nil {
		t.Fatalf("reserve ip: %v", err)
	}

	if _, err := classifyUnderDeadline(t, svc, service.ClassifyRequest{
		DeviceID: device.ID, TargetVLANID: models.VLANIoT,
		By: models.ByUser, Actor: testActor(),
	}); err != nil {
		t.Fatalf("classify: %v", err)
	}

	moved, err := repository.GetDevice(db, device.ID)
	if err != nil {
		t.Fatalf("reload device: %v", err)
	}
	if moved.ReservedIP != nil {
		t.Errorf("reservation %q followed the device into VLAN %d", *moved.ReservedIP, moved.VLANID)
	}

	reservations, err := repository.StaticReservations(db)
	if err != nil {
		t.Fatalf("load reservations: %v", err)
	}
	for _, r := range reservations {
		if r.IPAddress == "192.168.5.77" {
			t.Errorf("hostsfile still offers %s to a device now in VLAN %d", r.IPAddress, moved.VLANID)
		}
	}
}
