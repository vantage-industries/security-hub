package service_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gorm.io/gorm"

	"security-hub/internal/database"
	"security-hub/internal/models"
	"security-hub/internal/repository"
	"security-hub/internal/service"
	"security-hub/internal/system"
)

type countingFirewall struct {
	system.FirewallRenderer
	applies   atomic.Int32
	failFirst int32
}

func (c *countingFirewall) Apply(ctx context.Context, generation int, ruleset string) error {
	n := c.applies.Add(1)
	if n <= c.failFirst {
		return errors.New("transient apply failure")
	}
	return c.FirewallRenderer.Apply(ctx, generation, ruleset)
}

type countingHostapd struct {
	system.HostapdManager
	assigns atomic.Int32
}

func (c *countingHostapd) SyncAssignments(ctx context.Context, assignments []system.PSKAssignment) error {
	c.assigns.Add(1)
	return c.HostapdManager.SyncAssignments(ctx, assignments)
}

type steeringHostapd struct {
	system.HostapdManager
	stations    []system.Station
	stationsErr error

	mu      sync.Mutex
	deauths []string
}

func (s *steeringHostapd) ConnectedStations(context.Context) ([]system.Station, error) {
	if s.stationsErr != nil {
		return nil, s.stationsErr
	}
	return s.stations, nil
}

func (s *steeringHostapd) Deauthenticate(_ context.Context, mac string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deauths = append(s.deauths, mac)
	return nil
}

func (s *steeringHostapd) deauthed() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.deauths...)
}

func convergeOnce(t *testing.T, db *gorm.DB, rec *service.FirewallReconciler) {
	t.Helper()
	gen := bumpDesired(t, db)
	rec.Kick()

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	if outcome := rec.AwaitApplied(ctx, gen); outcome.Status != service.SyncApplied {
		t.Fatalf("outcome = %+v, want applied", outcome)
	}
}

func bumpDesired(t *testing.T, db *gorm.DB) int {
	t.Helper()
	var gen int
	err := database.Tx(context.Background(), db, func(_ context.Context, tx *gorm.DB) error {
		var err error
		gen, err = repository.BumpDesiredFirewallGeneration(tx)
		return err
	})
	if err != nil {
		t.Fatalf("bump desired generation: %v", err)
	}
	return gen
}

func awaitInSync(t *testing.T, db *gorm.DB) models.FirewallState {
	t.Helper()
	deadline := time.Now().Add(testTimeout)
	for {
		state, err := repository.GetFirewallState(db)
		if err != nil {
			t.Fatalf("load firewall state: %v", err)
		}
		if state.InSync() {
			return state
		}
		if time.Now().After(deadline) {
			t.Fatalf("reconciler did not converge: %+v", state)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestReconcilerConvergesOnKick(t *testing.T) {
	db := newServiceDB(t)
	seedTopology(t, db)
	deps := newDeps(t, db)
	rec := startReconciler(t, deps)

	gen := bumpDesired(t, db)
	rec.Kick()

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	outcome := rec.AwaitApplied(ctx, gen)
	if outcome.Status != service.SyncApplied {
		t.Fatalf("outcome = %+v, want applied", outcome)
	}

	if _, err := repository.GetFirewallGeneration(db, gen); err != nil {
		t.Errorf("generation %d was not recorded: %v", gen, err)
	}
	state := awaitInSync(t, db)
	if state.AppliedGeneration != gen || state.LastAppliedAt == nil {
		t.Errorf("state after convergence = %+v", state)
	}
}

// TestFailedTransactionTouchesNoKernelState is the rollback-divergence guarantee: an intent
// transaction that fails leaves the kernel — and the desired counter — exactly as they were.
func TestFailedTransactionTouchesNoKernelState(t *testing.T) {
	db := newServiceDB(t)
	device := seedTopology(t, db)

	deps := newDeps(t, db)
	fwSpy := &countingFirewall{FirewallRenderer: deps.Firewall}
	apSpy := &countingHostapd{HostapdManager: deps.Hostapd}
	deps.Firewall = fwSpy
	deps.Hostapd = apSpy

	rec := service.NewFirewallReconciler(deps, service.ReconcilerConfig{Wait: 2 * time.Second})
	svc := service.NewClassificationService(deps, rec)

	// Exhaust the cam VLAN: a one-address pool whose only address is already leased. Guest would
	// read as the natural choice and is not one — it is refused before the pool is ever consulted.
	cam := models.VLAN{
		VID: models.VLANCam, Name: "cam", DisplayName: "Cameras",
		SubnetCIDR: "192.168.40.0/24", GatewayIP: "192.168.40.1",
		DHCPPoolStart: "192.168.40.100", DHCPPoolEnd: "192.168.40.100", IsDeployed: true,
	}
	if err := db.Create(&cam).Error; err != nil {
		t.Fatalf("seed cam vlan: %v", err)
	}
	squatter := models.Device{
		VLANID: models.VLANCam, Classification: models.ClassCam,
		ClassifiedBy: models.ByUser, FirstSeen: time.Now().UTC(), IsActive: true,
	}
	if err := db.Create(&squatter).Error; err != nil {
		t.Fatalf("seed squatter: %v", err)
	}
	lease := models.IPLease{
		DeviceID: squatter.ID, MAC: "aabbccddeeff", IPAddress: "192.168.40.100",
		VLANID: models.VLANCam, IsCurrent: true, LeaseStart: time.Now().UTC(),
	}
	if err := db.Create(&lease).Error; err != nil {
		t.Fatalf("seed lease: %v", err)
	}

	before, err := repository.GetFirewallState(db)
	if err != nil {
		t.Fatalf("state before: %v", err)
	}

	if _, err := classifyUnderDeadline(t, svc, service.ClassifyRequest{
		DeviceID: device.ID, TargetVLANID: models.VLANCam,
		By: models.ByUser, Actor: testActor(),
	}); !errors.Is(err, service.ErrNoAddressesFree) {
		t.Fatalf("got %v, want ErrNoAddressesFree", err)
	}

	after, err := repository.GetFirewallState(db)
	if err != nil {
		t.Fatalf("state after: %v", err)
	}
	if after.DesiredGeneration != before.DesiredGeneration {
		t.Errorf("desired generation moved %d -> %d across a failed transaction",
			before.DesiredGeneration, after.DesiredGeneration)
	}
	if got := fwSpy.applies.Load(); got != 0 {
		t.Errorf("Apply ran %d times for a failed transaction", got)
	}
	if got := apSpy.assigns.Load(); got != 0 {
		t.Errorf("AssignVLAN ran %d times for a failed transaction", got)
	}
	var generations int64
	db.Model(&models.FirewallGeneration{}).Count(&generations)
	if generations != 0 {
		t.Errorf("%d generations recorded for a failed transaction", generations)
	}
	assertNoAuditEntries(t, db)
}

// hostapd binds the dynamic VLAN at association, so reloading wpa_psk_file leaves an already
// connected station in its old segment. Observed on the appliance: a device approved into VLAN 30
// stayed on the quarantine bridge indefinitely while the database, the UI and every device-scoped
// rule said 30.
func TestReconcilerDeauthenticatesAStationLeftInTheWrongSegment(t *testing.T) {
	db := newServiceDB(t)
	device := seedTopology(t, db)

	if err := db.Model(&device).Update("vlan_id", models.VLANIoT).Error; err != nil {
		t.Fatalf("move device: %v", err)
	}

	deps := newDeps(t, db)
	ap := &steeringHostapd{
		HostapdManager: deps.Hostapd,
		stations: []system.Station{
			{MAC: "5ce931aabbcc", PSKID: *device.PSKID, VLANID: models.VLANQuarantine},
		},
	}
	deps.Hostapd = ap
	rec := startReconciler(t, deps)

	convergeOnce(t, db, rec)

	got := ap.deauthed()
	if len(got) != 1 || got[0] != "5ce931aabbcc" {
		t.Fatalf("deauthenticated %v, want the one station whose radio VLAN is stale", got)
	}
}

// A station already in the segment the database assigns it must never be kicked — a reconciler
// that deauthenticates on every pass is an appliance where nothing stays connected.
func TestReconcilerLeavesCorrectlyPlacedStationsAlone(t *testing.T) {
	db := newServiceDB(t)
	device := seedTopology(t, db)

	deps := newDeps(t, db)
	ap := &steeringHostapd{
		HostapdManager: deps.Hostapd,
		stations: []system.Station{
			{MAC: "5ce931aabbcc", PSKID: *device.PSKID, VLANID: models.VLANQuarantine},
			{MAC: "aabbccddeeff", PSKID: "psk-unknown-to-the-database", VLANID: models.VLANIoT},
		},
	}
	deps.Hostapd = ap
	rec := startReconciler(t, deps)

	for range 3 {
		convergeOnce(t, db, rec)
	}

	if got := ap.deauthed(); len(got) != 0 {
		t.Errorf("deauthenticated %v, want nothing", got)
	}
}

// The cooldown is what separates "kick it once and let it come back" from a deauth every tick: a
// station needs seconds to reassociate, and a second kick inside that window prevents the very
// reassociation the first one asked for.
func TestReconcilerDeauthenticatesAStationOnlyOncePerCooldown(t *testing.T) {
	db := newServiceDB(t)
	device := seedTopology(t, db)

	if err := db.Model(&device).Update("vlan_id", models.VLANIoT).Error; err != nil {
		t.Fatalf("move device: %v", err)
	}

	deps := newDeps(t, db)
	ap := &steeringHostapd{
		HostapdManager: deps.Hostapd,
		// The station stays stale, as it would while it is still reassociating.
		stations: []system.Station{
			{MAC: "5ce931aabbcc", PSKID: *device.PSKID, VLANID: models.VLANQuarantine},
		},
	}
	deps.Hostapd = ap
	rec := startReconciler(t, deps)

	for range 4 {
		convergeOnce(t, db, rec)
	}

	if got := ap.deauthed(); len(got) != 1 {
		t.Errorf("deauthenticated %d times across 4 passes, want 1 inside the cooldown: %v",
			len(got), got)
	}
}

// A failed station read is not evidence that everybody is correctly placed, and it is not a
// reason to fail a pass whose psk file and ruleset both converged.
func TestReconcilerSurvivesAnUnreadableStationTable(t *testing.T) {
	db := newServiceDB(t)
	seedTopology(t, db)

	deps := newDeps(t, db)
	ap := &steeringHostapd{
		HostapdManager: deps.Hostapd,
		stationsErr:    errors.New("no control socket"),
	}
	deps.Hostapd = ap
	rec := startReconciler(t, deps)

	gen := bumpDesired(t, db)
	rec.Kick()

	state := awaitInSync(t, db)
	if state.AppliedGeneration != gen {
		t.Errorf("applied = %d, want %d — a station read failure must not fail the pass",
			state.AppliedGeneration, gen)
	}
	if state.LastError != "" {
		t.Errorf("last error = %q, want none", state.LastError)
	}
	if got := ap.deauthed(); len(got) != 0 {
		t.Errorf("deauthenticated %v on an unreadable station table", got)
	}
}

func TestReconcilerRetriesTransientFailure(t *testing.T) {
	db := newServiceDB(t)
	seedTopology(t, db)

	deps := newDeps(t, db)
	fwSpy := &countingFirewall{FirewallRenderer: deps.Firewall, failFirst: 2}
	deps.Firewall = fwSpy
	rec := startReconciler(t, deps)

	gen := bumpDesired(t, db)
	rec.Kick()

	state := awaitInSync(t, db)
	if state.AppliedGeneration != gen {
		t.Errorf("applied = %d, want %d", state.AppliedGeneration, gen)
	}
	if got := fwSpy.applies.Load(); got < 3 {
		t.Errorf("Apply ran %d times, want the 2 failures plus at least 1 success", got)
	}

	// One failure entry for the target and one recovery marker — the retries in between must
	// not appear in the chain.
	entries := auditEntriesByAction(t, db, "firewall.apply_result")
	var failures, successes int
	for _, e := range entries {
		switch e.Result {
		case models.AuditFailure:
			failures++
		case models.AuditSuccess:
			successes++
		}
	}
	if failures != 1 || successes != 1 {
		t.Errorf("apply_result entries: %d failures and %d successes, want exactly 1 of each", failures, successes)
	}
}

func TestReconcilerCoalescesBursts(t *testing.T) {
	db := newServiceDB(t)
	seedTopology(t, db)
	deps := newDeps(t, db)
	fwSpy := &countingFirewall{FirewallRenderer: deps.Firewall}
	deps.Firewall = fwSpy
	rec := startReconciler(t, deps)

	var last int
	for range 3 {
		last = bumpDesired(t, db)
		rec.Kick()
	}

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	if outcome := rec.AwaitApplied(ctx, last); outcome.Status != service.SyncApplied {
		t.Fatalf("outcome = %+v, want applied", outcome)
	}
	state := awaitInSync(t, db)
	if state.AppliedGeneration != last {
		t.Errorf("applied = %d, want the final desired %d", state.AppliedGeneration, last)
	}
	// Coalescing is permitted, duplicating is not: at most one pass per bump.
	if got := fwSpy.applies.Load(); got < 1 || got > 3 {
		t.Errorf("Apply ran %d times for 3 bumps, want 1..3", got)
	}
}

// TestAwaitAppliedTimesOutGracefully pins the degraded mode: a reconciler that is not running
// (or too slow) yields a pending outcome at the deadline — never a hang, never a panic.
func TestAwaitAppliedTimesOutGracefully(t *testing.T) {
	db := newServiceDB(t)
	seedTopology(t, db)
	rec := service.NewFirewallReconciler(newDeps(t, db), service.ReconcilerConfig{})

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	started := time.Now()
	outcome := rec.AwaitApplied(ctx, 1)
	if outcome.Status != service.SyncPending {
		t.Fatalf("outcome = %+v, want pending", outcome)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Errorf("AwaitApplied took %s to give up on a 50ms deadline", elapsed)
	}
}

func TestRollbackHoldSuspendsConvergence(t *testing.T) {
	db := newServiceDB(t)
	seedTopology(t, db)
	deps := newDeps(t, db)
	rec := startReconciler(t, deps)

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	// Each generation is awaited before the next is raised. Kicking twice in a burst lets the
	// reconciler coalesce them into a single pass — which it is designed to do — leaving the
	// first generation never recorded and nothing for the rollback below to replay.
	first := bumpDesired(t, db)
	rec.Kick()
	if outcome := rec.AwaitApplied(ctx, first); outcome.Status != service.SyncApplied {
		t.Fatalf("first convergence failed: %+v", outcome)
	}
	second := bumpDesired(t, db)
	rec.Kick()
	if outcome := rec.AwaitApplied(ctx, second); outcome.Status != service.SyncApplied {
		t.Fatalf("setup convergence failed: %+v", outcome)
	}

	if err := rec.Rollback(context.Background(), first); err != nil {
		t.Fatalf("rollback: %v", err)
	}

	// Several ticks pass (the test reconciler ticks every 50ms); the hold must keep the
	// kernel pinned to the rolled-back generation.
	time.Sleep(200 * time.Millisecond)
	state, err := repository.GetFirewallState(db)
	if err != nil {
		t.Fatalf("state: %v", err)
	}
	if state.AppliedGeneration != first || !state.RollbackHold {
		t.Fatalf("hold did not stick: %+v", state)
	}

	// New intent clears the hold and convergence resumes.
	third := bumpDesired(t, db)
	rec.Kick()
	if outcome := rec.AwaitApplied(ctx, third); outcome.Status != service.SyncApplied {
		t.Fatalf("post-rollback convergence failed: %+v", outcome)
	}
	state, _ = repository.GetFirewallState(db)
	if state.RollbackHold {
		t.Error("new intent must clear the rollback hold")
	}
}

// TestWindowsAreConvergedFromTheDatabase is the answer to "are all the rules still in the
// database?" — yes, and this proves it by wiping the kernel's view and watching the reconciler
// rebuild it from the rules alone. That is also the reboot story: kernel sets do not survive a
// restart, the rules do.
func TestWindowsAreConvergedFromTheDatabase(t *testing.T) {
	db := newServiceDB(t)
	device := seedTopology(t, db)
	deps := newDeps(t, db)
	rec := startReconciler(t, deps)
	svc := service.NewDeviceService(deps, rec)

	// The device must be in a segment to hold a lease the window can name.
	if _, err := classifyUnderDeadline(t, service.NewClassificationService(deps, rec),
		service.ClassifyRequest{
			DeviceID: device.ID, TargetVLANID: models.VLANIoT,
			By: models.ByUser, Actor: testActor(),
		}); err != nil {
		t.Fatalf("classify: %v", err)
	}

	rule, err := svc.GrantInternetWindow(context.Background(), device.ID, 30, testActor())
	if err != nil {
		t.Fatalf("GrantInternetWindow: %v", err)
	}
	lease, err := repository.GetCurrentDeviceLease(db, device.ID)
	if err != nil {
		t.Fatalf("current lease: %v", err)
	}

	waitForWindow := func(want bool) []system.Window {
		t.Helper()
		deadline := time.Now().Add(testTimeout)
		for {
			windows, err := deps.Windows.ActiveWindows(context.Background())
			if err != nil {
				t.Fatalf("ActiveWindows: %v", err)
			}
			found := false
			for _, w := range windows {
				if w.IPAddress == lease.IPAddress && w.VLANID == models.VLANIoT {
					found = true
				}
			}
			if found == want {
				return windows
			}
			if time.Now().After(deadline) {
				t.Fatalf("window present=%v, want %v: %+v", found, want, windows)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	// The grant reaches the kernel only through the reconciler — the service never calls it.
	granted := waitForWindow(true)
	for _, w := range granted {
		if w.IPAddress == lease.IPAddress && !w.ExpiresAt.After(time.Now().UTC()) {
			t.Errorf("granted window is already expired: %+v", w)
		}
	}

	// Wipe the kernel's view, exactly as a reboot would. The rule is untouched, so the next
	// pass must restore the grant with the time it has left.
	if err := deps.Windows.RevokeInternetWindow(context.Background(), models.VLANIoT, lease.IPAddress); err != nil {
		t.Fatalf("simulate reboot: %v", err)
	}
	rec.Kick()
	restored := waitForWindow(true)

	var remaining time.Duration
	for _, w := range restored {
		if w.IPAddress == lease.IPAddress {
			remaining = time.Until(w.ExpiresAt)
		}
	}
	// Restored with what is LEFT, not the original 30 minutes: a reboot must not extend access.
	if remaining <= 0 || remaining > 30*time.Minute {
		t.Errorf("restored window has %s left; a reboot must neither drop nor extend the grant", remaining)
	}
	if rule.ExpiresAt == nil {
		t.Fatal("the rule carries no deadline for the kernel to count toward")
	}

	// Revoking disables the rule; the reconciler then removes what the database no longer
	// justifies.
	if err := svc.RevokeInternetWindow(context.Background(), device.ID, testActor()); err != nil {
		t.Fatalf("RevokeInternetWindow: %v", err)
	}
	waitForWindow(false)
}

// TestWindowsSurviveAnApply pins the interaction between the two halves of the loop. `nft -f`
// replaces the table wholesale, which empties every set it declares — including the timed-access
// sets. If the reconciler did not refill them straight after applying, every device holding a
// window would lose its internet until the next tick, from an unrelated firewall change.
func TestWindowsSurviveAnApply(t *testing.T) {
	db := newServiceDB(t)
	device := seedTopology(t, db)
	deps := newDeps(t, db)
	rec := startReconciler(t, deps)
	svc := service.NewDeviceService(deps, rec)

	if _, err := classifyUnderDeadline(t, service.NewClassificationService(deps, rec),
		service.ClassifyRequest{
			DeviceID: device.ID, TargetVLANID: models.VLANIoT,
			By: models.ByUser, Actor: testActor(),
		}); err != nil {
		t.Fatalf("classify: %v", err)
	}
	if _, err := svc.GrantInternetWindow(context.Background(), device.ID, 30, testActor()); err != nil {
		t.Fatalf("GrantInternetWindow: %v", err)
	}
	lease, err := repository.GetCurrentDeviceLease(db, device.ID)
	if err != nil {
		t.Fatalf("current lease: %v", err)
	}

	hasWindow := func() bool {
		windows, err := deps.Windows.ActiveWindows(context.Background())
		if err != nil {
			t.Fatalf("ActiveWindows: %v", err)
		}
		for _, w := range windows {
			if w.IPAddress == lease.IPAddress {
				return true
			}
		}
		return false
	}

	deadline := time.Now().Add(testTimeout)
	for !hasWindow() {
		if time.Now().After(deadline) {
			t.Fatal("the grant never reached the kernel")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// An unrelated firewall apply, which on a real appliance replaces the table and empties
	// every set inside it.
	if _, err := service.NewFirewallService(deps, rec).Apply(context.Background(), testActor()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !hasWindow() {
		t.Fatal("an unrelated apply dropped a live internet window")
	}
}

// flushableFirewall models a kernel whose ruleset something else can remove — the deployed
// vendor script opens with `flush ruleset`, so this is not hypothetical.
type flushableFirewall struct {
	system.FirewallRenderer
	present atomic.Bool
	applies atomic.Int32
}

func (f *flushableFirewall) Installed(context.Context) (bool, error) { return f.present.Load(), nil }

func (f *flushableFirewall) Apply(ctx context.Context, generation int, ruleset string) error {
	if err := f.FirewallRenderer.Apply(ctx, generation, ruleset); err != nil {
		return err
	}
	f.applies.Add(1)
	f.present.Store(true)
	return nil
}

// TestReconcilerReinstallsAFlushedRuleset pins the self-healing property the generation counter
// cannot provide on its own: it records what this process did, not what is in the kernel now.
// Something else flushing the ruleset leaves the counter reading "applied" while the appliance
// is unprotected — which is precisely what happened on the hardware.
func TestReconcilerReinstallsAFlushedRuleset(t *testing.T) {
	db := newServiceDB(t)
	seedTopology(t, db)
	deps := newDeps(t, db)
	spy := &flushableFirewall{FirewallRenderer: deps.Firewall}
	deps.Firewall = spy
	rec := startReconciler(t, deps)

	gen := bumpDesired(t, db)
	rec.Kick()

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	if outcome := rec.AwaitApplied(ctx, gen); outcome.Status != service.SyncApplied {
		t.Fatalf("setup convergence failed: %+v", outcome)
	}
	before := spy.applies.Load()

	// Something else wipes it. No new intent follows — desired still equals applied.
	spy.present.Store(false)

	deadline := time.Now().Add(testTimeout)
	for !spy.present.Load() {
		if time.Now().After(deadline) {
			t.Fatal("the reconciler never noticed its ruleset had been removed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if spy.applies.Load() <= before {
		t.Error("the ruleset was reported present again without being reapplied")
	}
}

func TestReconcilerStopsCleanly(t *testing.T) {
	db := newServiceDB(t)
	seedTopology(t, db)
	rec := service.NewFirewallReconciler(newDeps(t, db), service.ReconcilerConfig{
		Interval: 20 * time.Millisecond,
	})

	ctx, cancel := context.WithCancel(context.Background())
	if err := rec.Start(ctx); err != nil {
		t.Fatalf("start: %v", err)
	}
	cancel()

	stopCtx, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	if err := rec.Stop(stopCtx); err != nil {
		t.Fatalf("reconciler did not stop before the deadline: %v", err)
	}
}

// A reservation only reaches the device when it next asks for a lease, and a 12-hour lease puts
// that hours away — during which the operator sees the address they set being ignored. The
// reconciler kicks the station so its reassociation carries the DHCP request the reservation
// answers. The kick must come after the hostsfile is written, or the device just asks for, and
// gets, the address it already had.
func TestReconcilerDeauthenticatesToTakeUpAReservation(t *testing.T) {
	db := newServiceDB(t)
	device := seedTopology(t, db)

	deps := newDeps(t, db)
	ap := &steeringHostapd{
		HostapdManager: deps.Hostapd,
		stations: []system.Station{
			{MAC: "5ce931aabbcc", PSKID: *device.PSKID, VLANID: models.VLANQuarantine},
		},
	}
	deps.Hostapd = ap
	rec := startReconciler(t, deps)

	if err := repository.SetReservedIP(db, device.ID, "192.168.5.77", true); err != nil {
		t.Fatalf("reserve ip: %v", err)
	}
	convergeOnce(t, db, rec)

	if got := ap.deauthed(); len(got) != 1 || got[0] != "5ce931aabbcc" {
		t.Fatalf("deauthenticated %v, want the one station holding a superseded address", got)
	}

	// The request is consumed. A device that is slow to return must not be kicked on every pass,
	// which would prevent the reassociation the first kick asked for.
	convergeOnce(t, db, rec)
	if got := ap.deauthed(); len(got) != 1 {
		t.Errorf("deauthenticated %d times, want the request consumed after one: %v", len(got), got)
	}

	fresh, err := repository.GetDevice(db, device.ID)
	if err != nil {
		t.Fatalf("reload device: %v", err)
	}
	if fresh.RenewalRequestedAt != nil {
		t.Errorf("renewal request still open at %v", fresh.RenewalRequestedAt)
	}
}

// A device already sitting on the address reserved for it has nothing to renew, and kicking it
// would cost a reassociation to arrive back where it started.
func TestReconcilerDoesNotKickADeviceAlreadyOnItsReservation(t *testing.T) {
	db := newServiceDB(t)
	device := seedTopology(t, db)

	lease, err := repository.GetCurrentDeviceLease(db, device.ID)
	if err != nil {
		t.Fatalf("current lease: %v", err)
	}

	deps := newDeps(t, db)
	ap := &steeringHostapd{
		HostapdManager: deps.Hostapd,
		stations: []system.Station{
			{MAC: "5ce931aabbcc", PSKID: *device.PSKID, VLANID: models.VLANQuarantine},
		},
	}
	deps.Hostapd = ap
	rec := startReconciler(t, deps)

	if err := repository.SetReservedIP(db, device.ID, lease.IPAddress, true); err != nil {
		t.Fatalf("reserve ip: %v", err)
	}
	convergeOnce(t, db, rec)

	if got := ap.deauthed(); len(got) != 0 {
		t.Errorf("deauthenticated %v, want nothing — the device already holds its reservation", got)
	}
}
