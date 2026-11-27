package service_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"

	"security-hub/internal/models"
	"security-hub/internal/repository"
	"security-hub/internal/service"
	"security-hub/internal/system/mock"
)

// deviationFixture builds a VLAN with a three-rule profile, materialised, so each test can perturb
// exactly one thing and see it reported.
func deviationFixture(t *testing.T) (*gorm.DB, *service.FirewallService, service.Deps) {
	t.Helper()

	db := newServiceDB(t)
	device := seedTopology(t, db)
	deps := newDeps(t, db)

	// Materialise by classifying the device into the IoT VLAN.
	rec := startReconciler(t, deps)
	classification := service.NewClassificationService(deps, rec)
	if _, err := classifyUnderDeadline(t, classification, service.ClassifyRequest{
		DeviceID: device.ID, TargetVLANID: models.VLANIoT, By: models.ByUser, Actor: testActor(),
	}); err != nil {
		t.Fatalf("seed classification: %v", err)
	}
	return db, service.NewFirewallService(deps, rec), deps
}

// TestDeviationsCleanBaseline: a freshly materialised VLAN matches its preset exactly, so nothing
// is reported. If this fails, every other deviation assertion is meaningless.
func TestDeviationsCleanBaseline(t *testing.T) {
	_, fw, _ := deviationFixture(t)

	dev, err := fw.Deviations(context.Background())
	if err != nil {
		t.Fatalf("Deviations: %v", err)
	}
	if dev.Total() != 0 {
		t.Errorf("a freshly materialised ruleset reported %d deviations: added=%d modified=%d removed=%d",
			dev.Total(), len(dev.Added), len(dev.Modified), len(dev.Removed))
	}
}

// TestDeviationsReportsAdded covers the first of the three readings: a hand-written rule.
func TestDeviationsReportsAdded(t *testing.T) {
	db, fw, _ := deviationFixture(t)

	vid := uint(models.VLANIoT)
	extra := models.FirewallRule{
		Scope: models.ScopeVLAN, VLANID: &vid, Origin: models.OriginUser,
		Priority: 5, Direction: models.DirectionEgress, DstZone: "internet",
		Action: models.ActionAccept, Enabled: true, Comment: "operator exception",
	}
	if err := repository.CreateFirewallRule(db, &extra); err != nil {
		t.Fatalf("create user rule: %v", err)
	}

	dev, err := fw.Deviations(context.Background())
	if err != nil {
		t.Fatalf("Deviations: %v", err)
	}
	if len(dev.Added) != 1 {
		t.Fatalf("added = %d, want 1", len(dev.Added))
	}
	if len(dev.Modified) != 0 || len(dev.Removed) != 0 {
		t.Errorf("a purely additive change was also reported as modified=%d removed=%d",
			len(dev.Modified), len(dev.Removed))
	}
}

// TestDeviationsReportsModifiedFieldByField is what OriginRef exists for: reporting *which* field
// diverged, not merely that something did.
func TestDeviationsReportsModifiedFieldByField(t *testing.T) {
	db, fw, _ := deviationFixture(t)

	rules, _, err := repository.ListFirewallRules(db,
		repository.FirewallRuleFilter{}, time.Now().UTC(), 100, 0)
	if err != nil {
		t.Fatalf("list rules: %v", err)
	}
	target := rules[0]
	target.Action = models.ActionAccept
	target.Priority = target.Priority + 7
	if err := repository.UpdateFirewallRule(db, &target); err != nil {
		t.Fatalf("perturb rule: %v", err)
	}

	dev, err := fw.Deviations(context.Background())
	if err != nil {
		t.Fatalf("Deviations: %v", err)
	}
	if len(dev.Modified) != 1 {
		t.Fatalf("modified = %d, want 1", len(dev.Modified))
	}
	changed := strings.Join(dev.Modified[0].ChangedFields, ",")
	for _, want := range []string{"priority", "action"} {
		if !strings.Contains(changed, want) {
			t.Errorf("changed fields %q missing %q", changed, want)
		}
	}
	// The template must come back alongside, or the UI cannot show what it should have been.
	if dev.Modified[0].PolicyRule.ID == 0 {
		t.Error("the modified entry carries no policy rule to compare against")
	}
}

// TestDeviationsReportsRemoved covers the reading most implementations miss: a preset rule that is
// not being enforced at all. Disabling is the realistic way this happens.
func TestDeviationsReportsRemoved(t *testing.T) {
	db, fw, _ := deviationFixture(t)

	rules, _, _ := repository.ListFirewallRules(db, repository.FirewallRuleFilter{}, time.Now().UTC(), 100, 0)
	victim := rules[0]
	if err := repository.DeleteFirewallRule(db, victim.ID); err != nil {
		t.Fatalf("delete rule: %v", err)
	}

	dev, err := fw.Deviations(context.Background())
	if err != nil {
		t.Fatalf("Deviations: %v", err)
	}
	if len(dev.Removed) != 1 {
		t.Fatalf("removed = %d, want 1", len(dev.Removed))
	}
	if dev.Removed[0].VLANID != models.VLANIoT {
		t.Errorf("removed rule reported against VLAN %d, want %d", dev.Removed[0].VLANID, models.VLANIoT)
	}
}

// TestExpiredRuleIsNotEnforced pins the canonical active predicate. Nothing
// deletes expired rows, so a read path that forgot the predicate would keep reporting — and
// rendering — a rule the kernel stopped enforcing.
func TestExpiredRuleIsNotEnforced(t *testing.T) {
	db, fw, deps := deviationFixture(t)

	vid := uint(models.VLANIoT)
	past := time.Now().UTC().Add(-time.Hour)
	expired := models.FirewallRule{
		Scope: models.ScopeVLAN, VLANID: &vid, Origin: models.OriginUser,
		Priority: 5, Direction: models.DirectionEgress, DstZone: "internet",
		Action: models.ActionAccept, Enabled: true, ExpiresAt: &past,
		Comment: "lapsed window",
	}
	if err := repository.CreateFirewallRule(db, &expired); err != nil {
		t.Fatalf("create expired rule: %v", err)
	}

	dev, err := fw.Deviations(context.Background())
	if err != nil {
		t.Fatalf("Deviations: %v", err)
	}
	if len(dev.Added) != 0 {
		t.Errorf("an expired rule was reported as an active deviation")
	}

	// And it must not reach the rendered ruleset either.
	ruleset, err := deps.Firewall.Render(context.Background())
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if strings.Contains(ruleset, "lapsed window") {
		t.Errorf("expired rule leaked into the rendered nftables output:\n%s", ruleset)
	}
}

// TestRenderProducesValidNftablesStructure asserts structure rather than shelling out to a
// parser, since invoking a real nft is forbidden.
func TestRenderProducesValidNftablesStructure(t *testing.T) {
	_, _, deps := deviationFixture(t)

	ruleset, err := deps.Firewall.Render(context.Background())
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	for _, want := range []string{
		"table inet securityhub {",
		"type filter hook input priority 0;",
		"type filter hook forward priority 0;",
		"type filter hook output priority 0;",
		"ct state established,related accept",
	} {
		if !strings.Contains(ruleset, want) {
			t.Errorf("rendered ruleset is missing %q:\n%s", want, ruleset)
		}
	}

	if open, close := strings.Count(ruleset, "{"), strings.Count(ruleset, "}"); open != close {
		t.Errorf("unbalanced braces: %d open, %d close:\n%s", open, close, ruleset)
	}

	// The hub must still be able to start a conversation of its own; a bare policy drop in output
	// would leave it unable to resolve a name or sync a clock.
	if !strings.Contains(ruleset, "upstream dns and ntp") {
		t.Errorf("output chain does not permit the appliance's own egress:\n%s", ruleset)
	}
}

// TestProfileRulesAreNotDirectlyEditable: an edit that the next materialisation would silently
// revert is refused rather than accepted and undone.
func TestProfileRulesAreNotDirectlyEditable(t *testing.T) {
	db, fw, _ := deviationFixture(t)

	rules, _, _ := repository.ListFirewallRules(db, repository.FirewallRuleFilter{}, time.Now().UTC(), 100, 0)
	drop := models.ActionDrop

	_, err := fw.Update(context.Background(), rules[0].ID,
		service.UpdateRuleRequest{Action: &drop}, testActor())
	if !errors.Is(err, service.ErrProfileRuleEdit) {
		t.Errorf("update: got %v, want ErrProfileRuleEdit", err)
	}

	if err := fw.Delete(context.Background(), rules[0].ID, testActor()); !errors.Is(err, service.ErrProfileRuleEdit) {
		t.Errorf("delete: got %v, want ErrProfileRuleEdit", err)
	}
}

// TestCreateForcesUserOrigin stops a request laundering a hand-written rule into the preset, which
// would make it invisible to the deviation report.
func TestCreateForcesUserOrigin(t *testing.T) {
	_, fw, _ := deviationFixture(t)

	vid := uint(models.VLANIoT)
	ref := uint(999)
	created, err := fw.Create(context.Background(), models.FirewallRule{
		Scope: models.ScopeVLAN, VLANID: &vid,
		Origin: models.OriginProfile, OriginRef: &ref, // both should be overridden
		Priority: 1, Direction: models.DirectionEgress, DstZone: "any",
		Action: models.ActionAccept, Enabled: true,
	}, testActor())
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if created.Origin != models.OriginUser {
		t.Errorf("Origin = %q, want user", created.Origin)
	}
	if created.OriginRef != nil {
		t.Errorf("OriginRef = %v, want nil", *created.OriginRef)
	}
}

// TestCreateRejectsScopeViolations pins the invariant the schema cannot express yet.
func TestCreateRejectsScopeViolations(t *testing.T) {
	_, fw, _ := deviationFixture(t)

	_, err := fw.Create(context.Background(), models.FirewallRule{
		Scope:    models.ScopeVLAN, // no VLANID
		Priority: 1, Direction: models.DirectionEgress, Action: models.ActionAccept,
	}, testActor())
	if !errors.Is(err, service.ErrInvalidRule) {
		t.Errorf("got %v, want ErrInvalidRule", err)
	}
}

// TestApplyAndRollback covers the generation bookkeeping through the reconciler: each apply
// bumps the desired generation and converges within the wait window, and a rollback pins the
// applied generation with the hold that keeps convergence suspended.
func TestApplyAndRollback(t *testing.T) {
	db, fw, _ := deviationFixture(t)
	ctx := context.Background()

	first, err := fw.Apply(ctx, testActor())
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if first.Sync.Status != service.SyncApplied {
		t.Fatalf("first apply sync = %q (%s), want applied", first.Sync.Status, first.Sync.Error)
	}
	second, err := fw.Apply(ctx, testActor())
	if err != nil {
		t.Fatalf("Apply again: %v", err)
	}
	if second.Generation <= first.Generation {
		t.Errorf("generations did not advance: %d then %d", first.Generation, second.Generation)
	}
	if second.Sync.Status != service.SyncApplied {
		t.Fatalf("second apply sync = %q, want applied", second.Sync.Status)
	}

	if err := fw.Rollback(ctx, first.Generation, testActor()); err != nil {
		t.Errorf("Rollback to %d: %v", first.Generation, err)
	}
	state, err := repository.GetFirewallState(db)
	if err != nil {
		t.Fatalf("load firewall state: %v", err)
	}
	if state.AppliedGeneration != first.Generation {
		t.Errorf("applied = %d after rollback, want %d", state.AppliedGeneration, first.Generation)
	}
	if !state.RollbackHold {
		t.Error("rollback must set the hold, or the next tick re-applies head and undoes the operator")
	}

	if err := fw.Rollback(ctx, 9999, testActor()); !errors.Is(err, service.ErrGenerationNotFound) {
		t.Errorf("rollback to a nonexistent generation: got %v, want ErrGenerationNotFound", err)
	}

	// New intent clears the hold and convergence resumes past the rolled-back point.
	third, err := fw.Apply(ctx, testActor())
	if err != nil {
		t.Fatalf("Apply after rollback: %v", err)
	}
	if third.Sync.Status != service.SyncApplied {
		t.Fatalf("post-rollback apply sync = %q, want applied", third.Sync.Status)
	}
	state, _ = repository.GetFirewallState(db)
	if state.RollbackHold {
		t.Error("new intent must clear the rollback hold")
	}
}

// The hub is the router. Filter chains alone can be entirely correct while no segment reaches the
// internet, and that failure reads as a routing problem rather than a firewall one — so the
// masquerade is asserted explicitly rather than left to the structural test above.
// TestRenderAdmitsTheManagementPathFirst is the single most consequential assertion in the
// suite. This appliance is router, access point and firewall at once, and it is administered
// over an interface the ruleset itself controls. A rendered input chain that drops that
// interface removes the network and the means of repairing it in the same instant — recovery
// means walking to the box with a serial cable. The rule must exist, and it must come before
// anything that could go wrong further down.
func TestRenderAdmitsTheManagementPathFirst(t *testing.T) {
	_, _, deps := deviationFixture(t)

	ruleset, err := deps.Firewall.Render(context.Background())
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	inputChain := chainBody(t, ruleset, "chain input {")
	want := `iifname "tailscale0" accept`
	if !strings.Contains(inputChain, want) {
		t.Fatalf("the management interface is not admitted at all:\n%s", inputChain)
	}

	// "First" is not decoration: a drop or a policy change above this line would strand the
	// operator regardless of the accept below it.
	lines := strings.Split(strings.TrimSpace(inputChain), "\n")
	var idx int
	for i, line := range lines {
		if strings.Contains(line, want) {
			idx = i
			break
		}
	}
	for _, earlier := range lines[:idx] {
		if strings.Contains(earlier, "drop") && !strings.Contains(earlier, "policy drop") {
			t.Errorf("a drop precedes the management accept, which can strand the operator:\n%s", inputChain)
		}
	}
	if idx > 1 {
		t.Errorf("the management accept is at line %d of the input chain; it must lead:\n%s", idx, inputChain)
	}
}

func TestRenderQueuesInspectedSegmentsToTheIDS(t *testing.T) {
	_, _, deps := deviationFixture(t)

	ruleset, err := deps.Firewall.Render(context.Background())
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	ids := chainBody(t, ruleset, "chain ids_forward {")

	for _, want := range []string{
		`type filter hook forward priority 10; policy accept;`,
		`iifname "br-vlan50" queue flags bypass to 0`,
		`oifname "br-vlan50" queue flags bypass to 0`,
	} {
		if !strings.Contains(ids, want) {
			t.Errorf("missing %q in the IDS chain:\n%s", want, ids)
		}
	}
	if strings.Contains(ruleset, "queue to ") {
		t.Error("an IDS queue rule without `flags bypass` turns a Suricata crash into a black hole")
	}
	input := chainBody(t, ruleset, "chain ids_input {")
	if !strings.Contains(input, `type filter hook input priority 10;`) || !strings.Contains(input, `iifname "br-vlan50" queue`) {
		t.Errorf("inspected input is not queued after the input filter:\n%s", input)
	}
}

func TestRenderKeepsTheIDSQueueOutOfTheFilterChains(t *testing.T) {
	_, _, deps := deviationFixture(t)

	ruleset, err := deps.Firewall.Render(context.Background())
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	for _, header := range []string{"chain forward {", "chain input {"} {
		if body := chainBody(t, ruleset, header); strings.Contains(body, "queue") {
			t.Errorf("%s queues to the IDS, so an accept verdict skips its drops:\n%s", header, body)
		}
	}
}

// A device can configure an address belonging to another segment; it cannot arrive on another
// interface. Matching on iifname/oifname is the check an attacker on the LAN cannot forge, and
// it is what the deployed ruleset already does.
func TestRenderMatchesSegmentsByInterface(t *testing.T) {
	_, _, deps := deviationFixture(t)

	ruleset, err := deps.Firewall.Render(context.Background())
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	forward := forwardPath(t, ruleset)

	if !strings.Contains(forward, `iifname "br-vlan50"`) {
		t.Errorf("segment rules are not matched by interface:\n%s", forward)
	}
	// The IoT segment has an interface, so no rule should fall back to its subnet.
	if strings.Contains(forward, "ip saddr 192.168.50.0/24") {
		t.Errorf("a spoofable subnet match survived where an interface was available:\n%s", forward)
	}
}

func forwardPath(t *testing.T, ruleset string) string {
	t.Helper()
	start := strings.Index(ruleset, "chain forward {")
	end := strings.Index(ruleset, "chain output {")
	if start < 0 || end < start {
		t.Fatalf("no forward path in:\n%s", ruleset)
	}
	return ruleset[start:end]
}

func TestRenderLetsTheSourceSegmentDenyWhatTheDestinationAccepts(t *testing.T) {
	db, _, deps := deviationFixture(t)

	trusted := models.VLAN{
		VID: models.VLANTrusted, Name: "trusted", DisplayName: "Trusted",
		SubnetCIDR: "192.168.10.0/24", GatewayIP: "192.168.10.1", InterfaceName: "br-vlan10", IsDeployed: true,
	}
	if err := db.Create(&trusted).Error; err != nil {
		t.Fatalf("create trusted vlan: %v", err)
	}
	vid := trusted.VID
	if err := db.Create(&models.FirewallRule{
		Scope: models.ScopeVLAN, VLANID: &vid, Origin: models.OriginProfile, Priority: 1,
		Direction: models.DirectionIngress, DstZone: "any", Action: models.ActionAccept, Enabled: true,
	}).Error; err != nil {
		t.Fatalf("create ingress accept: %v", err)
	}

	ruleset, err := deps.Firewall.Render(context.Background())
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	forward := chainBody(t, ruleset, "chain forward {")
	if strings.Contains(forward, "accept comment") {
		t.Errorf("a profile accept sits in the shared forward chain, where it outranks other segments' drops:\n%s", forward)
	}
	if !strings.Contains(forward, `iifname "br-vlan50" jump from_iot`) {
		t.Errorf("traffic from the IoT segment is not sent through its own policy first:\n%s", forward)
	}
	if !strings.Contains(chainBody(t, ruleset, "chain from_iot {"), `iifname "br-vlan50" ip daddr @lan_subnets drop`) {
		t.Error("the IoT segment's lateral drop is not in its source chain")
	}
	if !strings.Contains(chainBody(t, ruleset, "chain to_trusted {"), "accept comment") {
		t.Error("the trusted segment's ingress accept is not in its destination chain")
	}
	if strings.Contains(chainBody(t, ruleset, "chain from_iot {"), " accept comment") {
		t.Error("a source accept admits the packet outright instead of handing it to the destination's policy")
	}
}

// chainBody extracts one chain's body for assertions about ordering within it.
func chainBody(t *testing.T, ruleset, header string) string {
	t.Helper()
	start := strings.Index(ruleset, header)
	if start < 0 {
		t.Fatalf("no %q in:\n%s", header, ruleset)
	}
	rest := ruleset[start+len(header):]
	end := strings.Index(rest, "\n\t}")
	if end < 0 {
		t.Fatalf("unterminated %q", header)
	}
	return rest[:end]
}

func TestRenderEmitsNATChains(t *testing.T) {
	_, _, deps := deviationFixture(t)

	ruleset, err := deps.Firewall.Render(context.Background())
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	for _, want := range []string{
		"type nat hook postrouting priority srcnat; policy accept;",
		`oifname "eth0" masquerade`,
		"type nat hook prerouting priority dstnat; policy accept;",
		"udp dport 53 redirect to :53",
		"tcp dport 53 redirect to :53",
	} {
		if !strings.Contains(ruleset, want) {
			t.Errorf("rendered ruleset is missing %q:\n%s", want, ruleset)
		}
	}

	if open, close := strings.Count(ruleset, "{"), strings.Count(ruleset, "}"); open != close {
		t.Errorf("unbalanced braces: %d open, %d close:\n%s", open, close, ruleset)
	}

	// NAT must not restate policy. The forward chain decides who may reach the internet; if the
	// masquerade started dropping or filtering, the two would drift and the ruleset would enforce
	// something no single chain describes.
	natStart := strings.Index(ruleset, "chain postrouting")
	if natStart < 0 {
		t.Fatal("no postrouting chain")
	}
	if strings.Contains(ruleset[natStart:], "drop") {
		t.Errorf("postrouting chain filters traffic; masquerade is mechanism, not policy:\n%s",
			ruleset[natStart:])
	}
}

// An unset uplink renders no masquerade at all rather than guessing an interface name. Guessing
// would produce a ruleset that looks complete and silently blackholes every segment's egress.
func TestRenderWithoutWANOmitsMasquerade(t *testing.T) {
	db, _, _ := deviationFixture(t)

	ruleset, err := mock.NewFirewallRenderer(db, mock.FirewallOptions{DNSInterception: true}).
		Render(context.Background())
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if strings.Contains(ruleset, "masquerade") {
		t.Errorf("masquerade rendered with no WAN interface configured:\n%s", ruleset)
	}
	if !strings.Contains(ruleset, "chain prerouting") {
		t.Error("DNS interception was dropped along with the masquerade")
	}
}

func TestRenderDNSInterceptionDisabled(t *testing.T) {
	db, _, _ := deviationFixture(t)

	ruleset, err := mock.NewFirewallRenderer(db, mock.FirewallOptions{WANInterface: "eth0"}).
		Render(context.Background())
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if strings.Contains(ruleset, "chain prerouting") {
		t.Errorf("prerouting chain rendered with interception disabled:\n%s", ruleset)
	}
	if !strings.Contains(ruleset, "masquerade") {
		t.Error("masquerade was dropped along with DNS interception")
	}
}

func windowFixture(t *testing.T) (*gorm.DB, service.Deps, models.FirewallRule) {
	t.Helper()

	db := newServiceDB(t)
	device := seedTopology(t, db)
	deps := newDeps(t, db)
	rec := startReconciler(t, deps)

	classification := service.NewClassificationService(deps, rec)
	if _, err := classifyUnderDeadline(t, classification, service.ClassifyRequest{
		DeviceID: device.ID, TargetVLANID: models.VLANIoT, By: models.ByUser, Actor: testActor(),
	}); err != nil {
		t.Fatalf("seed classification: %v", err)
	}

	rule, err := service.NewDeviceService(deps, rec).
		GrantInternetWindow(context.Background(), device.ID, 15, testActor())
	if err != nil {
		t.Fatalf("GrantInternetWindow: %v", err)
	}
	return db, deps, rule
}

func TestTimedWindowOutranksTheProfileDropItExcepts(t *testing.T) {
	_, deps, _ := windowFixture(t)

	ruleset, err := deps.Firewall.Render(context.Background())
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	forward := forwardPath(t, ruleset)

	window := strings.Index(forward, "@iot_window")
	if window < 0 {
		t.Fatalf("no timed window rendered at all:\n%s", forward)
	}
	// Any drop constraining this segment above the window would shadow it.
	for _, line := range strings.Split(forward[:window], "\n") {
		if strings.Contains(line, `iifname "br-vlan50"`) && strings.Contains(line, " drop") {
			t.Errorf("a drop for the segment precedes its timed window, making the grant "+
				"unreachable:\n%s\nwindow at offset %d", line, window)
		}
	}
}

// TestTimedWindowIsConstrainedToItsDestination pins the second half of the same defect. The
// window branch built its line from scratch — interface, set membership, action — and dropped
// DstZone, Protocol and DstPort on the floor, so a grant meant for a vendor cloud accepted
// everything the device sent, every other segment included. Fixing the priority without this
// would have converted dead code into a lateral-movement hole.
func TestTimedWindowIsConstrainedToItsDestination(t *testing.T) {
	_, deps, _ := windowFixture(t)

	ruleset, err := deps.Firewall.Render(context.Background())
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	forward := forwardPath(t, ruleset)

	var line string
	for _, l := range strings.Split(forward, "\n") {
		if strings.Contains(l, "@iot_window") {
			line = l
			break
		}
	}
	if line == "" {
		t.Fatalf("no timed window rendered:\n%s", forward)
	}
	// DstZone is "internet", which is "not any local subnet".
	if !strings.Contains(line, "ip daddr != @lan_subnets") {
		t.Errorf("timed window carries no destination constraint, so it accepts traffic to "+
			"every other segment as well as the internet:\n%s", line)
	}
}

// A grant in a segment without an internet drop referenced an undeclared set and nft -c refused
// the whole ruleset.
func TestTimedWindowSetIsDeclaredWhereverItIsReferenced(t *testing.T) {
	db := newServiceDB(t)
	device := seedTopology(t, db)
	deps := newDeps(t, db)
	rec := startReconciler(t, deps)

	if _, err := service.NewDeviceService(deps, rec).
		GrantInternetWindow(context.Background(), device.ID, 15, testActor()); err != nil {
		t.Fatalf("GrantInternetWindow: %v", err)
	}

	ruleset, err := deps.Firewall.Render(context.Background())
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if !strings.Contains(ruleset, "@quarantine_window") {
		t.Fatalf("grant did not render as set membership:\n%s", ruleset)
	}
	if !strings.Contains(ruleset, "set quarantine_window {") {
		t.Errorf("ruleset references @quarantine_window without declaring it, which nft -c "+
			"rejects:\n%s", ruleset)
	}
}

// TestInterVLANRuleDoesNotBlockAllEgress pins a rule that read correctly and behaved as something
// much broader. Direction inter_vlan with DstZone "any" rendered as a bare `iifname X drop`,
// because "any" contributes no match and inter_vlan was handled identically to egress — so a rule
// commented "no lateral movement" dropped internet egress too and shadowed every rule below it.
func TestInterVLANRuleDoesNotBlockAllEgress(t *testing.T) {
	_, deps, _ := windowFixture(t)

	ruleset, err := deps.Firewall.Render(context.Background())
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	forward := forwardPath(t, ruleset)

	for _, line := range strings.Split(forward, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, `iifname "br-vlan50"`) || !strings.Contains(trimmed, "origin:profile") {
			continue
		}
		// A segment-wide drop with no destination and no protocol match is a total egress block.
		if strings.HasPrefix(trimmed, `iifname "br-vlan50" drop`) {
			t.Errorf("inter_vlan rule rendered as an unconditional segment drop:\n%s", trimmed)
		}
	}
	if !strings.Contains(forward, `iifname "br-vlan50" ip daddr @lan_subnets drop`) {
		t.Errorf("inter_vlan rule lost its LAN destination, so lateral movement is no longer "+
			"what it constrains:\n%s", forward)
	}
}
