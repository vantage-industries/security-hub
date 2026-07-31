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
)

// deviationFixture builds a VLAN with a three-rule profile, materialised, so each test can perturb
// exactly one thing and see it reported.
func deviationFixture(t *testing.T) (*gorm.DB, *service.FirewallService, service.Deps) {
	t.Helper()

	db := newServiceDB(t)
	device := seedTopology(t, db)
	deps := newDeps(t, db)

	// Materialise by classifying the device into the IoT VLAN.
	classification := service.NewClassificationService(deps)
	if _, err := classifyUnderDeadline(t, classification, service.ClassifyRequest{
		DeviceID: device.ID, TargetVLANID: models.VLANIoT, By: models.ByUser, Actor: testActor(),
	}); err != nil {
		t.Fatalf("seed classification: %v", err)
	}
	return db, service.NewFirewallService(deps), deps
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

// TestExpiredRuleIsNotEnforced pins the canonical active predicate (DECISIONS.md A20). Nothing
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

// TestRenderProducesValidNftablesStructure is CLAUDE.md 13.11. CLAUDE.md 14 forbids invoking nft,
// so this asserts structure rather than shelling out to a parser.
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

// TestCreateRejectsScopeViolations pins the CLAUDE.md 5.2 invariant the schema cannot express yet.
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

// TestApplyAndRollback covers the generation bookkeeping DECISIONS.md A13 added.
func TestApplyAndRollback(t *testing.T) {
	_, fw, _ := deviationFixture(t)
	ctx := context.Background()

	first, err := fw.Apply(ctx, testActor())
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	second, err := fw.Apply(ctx, testActor())
	if err != nil {
		t.Fatalf("Apply again: %v", err)
	}
	if second <= first {
		t.Errorf("generations did not advance: %d then %d", first, second)
	}

	if err := fw.Rollback(ctx, first, testActor()); err != nil {
		t.Errorf("Rollback to %d: %v", first, err)
	}
	if err := fw.Rollback(ctx, 9999, testActor()); !errors.Is(err, service.ErrGenerationNotFound) {
		t.Errorf("rollback to a nonexistent generation: got %v, want ErrGenerationNotFound", err)
	}
}
