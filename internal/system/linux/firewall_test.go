package linux

import (
	"context"
	"strings"
	"testing"
	"time"

	"security-hub/internal/system"
	"security-hub/internal/system/runner"
)

// stubRenderer supplies Render so Firewall can embed a FirewallRenderer without a database.
type stubRenderer struct{ ruleset string }

func (s stubRenderer) Render(context.Context) (string, error) { return s.ruleset, nil }
func (stubRenderer) Apply(context.Context, int, string) error { return nil }
func (stubRenderer) Confirm(context.Context, int)             {}
func (stubRenderer) Installed(context.Context) (bool, error)  { return true, nil }
func (stubRenderer) Rollback(context.Context, int) error      { return nil }

var _ system.FirewallRenderer = stubRenderer{}

func newTestFirewall(t *testing.T, window time.Duration) (*Firewall, *runner.Scripted) {
	t.Helper()
	run := runner.NewScripted()
	run.Respond(nftPath+" list ruleset", "table inet securityhub {\n\t# previous\n}\n")
	return NewFirewall(stubRenderer{}, run, FirewallOptions{
		GenerationDir: t.TempDir(), ConfirmWindow: window,
		Family: "inet", Table: "securityhub",
	}), run
}

func nftInvocations(t *testing.T, run *runner.Scripted) []runner.Command {
	t.Helper()
	var out []runner.Command
	for _, c := range run.Calls() {
		if c.Path == nftPath {
			out = append(out, c)
		}
	}
	return out
}

func TestApplyPipesTheRulesetThroughStdin(t *testing.T) {
	fw, run := newTestFirewall(t, 0)

	const ruleset = "table inet securityhub {\n\tchain input { type filter hook input priority 0; }\n}\n"
	if err := fw.Apply(context.Background(), 7, ruleset); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	var applied *runner.Command
	for _, c := range nftInvocations(t, run) {
		if len(c.Args) == 2 && c.Args[0] == "-f" && c.Args[1] == "-" {
			applied = &c
		}
	}
	if applied == nil {
		t.Fatalf("no `nft -f -` invocation: %+v", run.Calls())
	}
	// A ruleset exceeds any argv limit, and /proc/<pid>/cmdline is world-readable — stdin is
	// the only correct channel for it.
	if !strings.Contains(string(applied.Stdin), ruleset) {
		t.Errorf("ruleset did not travel via stdin: %q", string(applied.Stdin))
	}
	for _, arg := range applied.Args {
		if strings.Contains(arg, "chain input") {
			t.Error("the ruleset leaked into argv")
		}
	}
}

// The generation must be on disk before it is applied. A crash between the write and the apply
// leaves an unapplied file, which is harmless; the reverse leaves a live ruleset with no
// recorded way back.
func TestApplyRecordsTheGenerationBeforeApplying(t *testing.T) {
	fw, _ := newTestFirewall(t, 0)

	const ruleset = "table inet securityhub {\n}\n"
	if err := fw.Apply(context.Background(), 3, ruleset); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	replayed, err := fw.loadGeneration(3)
	if err != nil {
		t.Fatalf("the applied generation was not recorded: %v", err)
	}
	if replayed != ruleset {
		t.Errorf("recorded ruleset differs from the applied one:\n%q", replayed)
	}
}

// The restore must reinstate the WHOLE previous ruleset, not merely remove ours. An apply that
// also retires a legacy table has deleted something the operator was relying on, and undoing
// only half of that leaves the appliance with no filter chains and no masquerade — strictly
// worse than the ruleset that failed to be confirmed. Observed on the appliance as an empty
// `nft list tables` after an unconfirmed apply.
func TestUnconfirmedApplyRestoresTheRetiredTableToo(t *testing.T) {
	run := runner.NewScripted()
	run.Respond(nftPath+" list ruleset", "table ip vantageos {\n\t# legacy\n}\n")
	fw := NewFirewall(stubRenderer{}, run, FirewallOptions{
		GenerationDir: t.TempDir(), ConfirmWindow: 40 * time.Millisecond,
		Family: "inet", Table: "securityhub",
		RetireFamily: "ip", RetireTable: "vantageos",
	})

	if err := fw.Apply(context.Background(), 1, "table inet securityhub {\n}\n"); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for {
		for _, c := range nftInvocations(t, run) {
			if !strings.Contains(string(c.Stdin), "# legacy") {
				continue
			}
			// The retired table comes back, and the replay flushes first so it is a true
			// restore rather than a merge into whatever the failed apply left behind.
			if !strings.Contains(string(c.Stdin), "flush ruleset") {
				t.Fatalf("restore did not flush before replaying:\n%s", c.Stdin)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the retired table was never restored: %+v", run.Calls())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// The dead-man switch is the whole reason an operator can apply a ruleset to the box they are
// administering it through. An unconfirmed apply must put the previous ruleset back on its own.
func TestUnconfirmedApplyRestoresThePreviousRuleset(t *testing.T) {
	fw, run := newTestFirewall(t, 40*time.Millisecond)

	if err := fw.Apply(context.Background(), 1, "table inet securityhub { # new\n}\n"); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for {
		var restores int
		for _, c := range nftInvocations(t, run) {
			if len(c.Args) == 2 && c.Args[0] == "-f" && strings.Contains(string(c.Stdin), "# previous") {
				restores++
			}
		}
		if restores > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the previous ruleset was never restored: %+v", run.Calls())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Confirming is what a reachable appliance does. Once confirmed, nothing may undo the operator's
// change behind their back.
func TestConfirmedApplyIsNotRestored(t *testing.T) {
	fw, run := newTestFirewall(t, 40*time.Millisecond)

	if err := fw.Apply(context.Background(), 1, "table inet securityhub { # new\n}\n"); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	fw.Confirm(context.Background(), 1)

	time.Sleep(150 * time.Millisecond)
	for _, c := range nftInvocations(t, run) {
		if strings.Contains(string(c.Stdin), "# previous") {
			t.Fatal("a confirmed generation was rolled back anyway")
		}
	}
}

// Confirming a generation that is not the armed one must not disarm the switch: a stale confirm
// arriving late would otherwise make the current apply permanent without anyone vouching for it.
func TestConfirmIgnoresAStaleGeneration(t *testing.T) {
	fw, _ := newTestFirewall(t, time.Minute)

	if err := fw.Apply(context.Background(), 5, "table inet securityhub { # new\n}\n"); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	fw.Confirm(context.Background(), 4)

	fw.mu.Lock()
	armed := fw.armed
	fw.mu.Unlock()
	if armed == nil {
		t.Fatal("a stale confirm disarmed the switch protecting the current generation")
	}
	if armed.generation != 5 {
		t.Errorf("armed generation = %d, want 5", armed.generation)
	}
}

// Rollback replays what was recorded rather than re-rendering: during an incident the only
// useful meaning is "put back exactly what was running".
func TestRollbackReplaysTheRecordedGeneration(t *testing.T) {
	fw, run := newTestFirewall(t, 0)

	const gen2 = "table inet securityhub { # generation two\n}\n"
	if err := fw.Apply(context.Background(), 2, gen2); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if err := fw.Apply(context.Background(), 3, "table inet securityhub { # generation three\n}\n"); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	if err := fw.Rollback(context.Background(), 2); err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	calls := nftInvocations(t, run)
	last := calls[len(calls)-1]
	if !strings.Contains(string(last.Stdin), "# generation two") {
		t.Errorf("rollback replayed %q, want the recorded generation 2", string(last.Stdin))
	}
	if strings.Contains(string(last.Stdin), "# generation three") {
		t.Error("rollback replayed the newer generation")
	}
}

// A rollback is a deliberate act taken while looking at the appliance, so it must disarm rather
// than re-arm — the switch guards against exactly what the operator is now doing on purpose.
func TestRollbackDisarmsTheDeadManSwitch(t *testing.T) {
	fw, _ := newTestFirewall(t, time.Minute)

	if err := fw.Apply(context.Background(), 1, "table inet securityhub { # one\n}\n"); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if err := fw.Rollback(context.Background(), 1); err != nil {
		t.Fatalf("Rollback: %v", err)
	}

	fw.mu.Lock()
	armed := fw.armed
	fw.mu.Unlock()
	if armed != nil {
		t.Error("a deliberate rollback left the dead-man switch armed")
	}
}

func TestRollbackToAnUnrecordedGenerationFails(t *testing.T) {
	fw, _ := newTestFirewall(t, 0)
	if err := fw.Rollback(context.Background(), 99); err == nil {
		t.Fatal("rolling back to a generation with no recorded ruleset should fail")
	}
}

// The ruleset must be installed as a replacement, not merged into whatever is already there.
// The idiom is `table` (create if absent) then `delete` then the definition, all in one nft
// transaction — deleting rather than flushing, so chains and sets the new ruleset no longer
// declares cannot linger and go on matching traffic nobody can account for.
func TestApplyReplacesTheTableAtomically(t *testing.T) {
	fw, run := newTestFirewall(t, 0)

	if err := fw.Apply(context.Background(), 1, "table inet securityhub {\n}\n"); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	var installed string
	for _, c := range nftInvocations(t, run) {
		if len(c.Args) == 2 && c.Args[0] == "-f" {
			installed = string(c.Stdin)
		}
	}
	create := strings.Index(installed, "table inet securityhub\n")
	del := strings.Index(installed, "delete table inet securityhub")
	body := strings.Index(installed, "table inet securityhub {")
	if create < 0 || del < 0 || body < 0 {
		t.Fatalf("transaction is not the atomic replace idiom:\n%s", installed)
	}
	if !(create < del && del < body) {
		t.Errorf("create/delete/define are out of order:\n%s", installed)
	}
	if strings.Contains(installed, "flush table") {
		t.Error("flushing leaves behind chains and sets the new ruleset no longer declares")
	}
}

// A malformed ruleset must be caught by `nft -c` before it reaches the kernel. Catching it at
// apply time means a failed generation the reconciler retries; catching it with the dead-man
// switch would mean the appliance spent the whole confirm window under a bad ruleset.
func TestApplyValidatesBeforeInstalling(t *testing.T) {
	fw, run := newTestFirewall(t, 0)

	if err := fw.Apply(context.Background(), 1, "table inet securityhub {\n}\n"); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	var checkIdx, installIdx = -1, -1
	for i, c := range nftInvocations(t, run) {
		switch {
		case len(c.Args) == 3 && c.Args[0] == "-c":
			checkIdx = i
		case len(c.Args) == 2 && c.Args[0] == "-f":
			installIdx = i
		}
	}
	if checkIdx < 0 {
		t.Fatalf("no `nft -c` validation before install: %+v", run.Calls())
	}
	if installIdx < checkIdx {
		t.Error("the ruleset was installed before it was validated")
	}
}

// The legacy table is retired in the same transaction as the replacement. Two rulesets at the
// same netfilter hooks are evaluated with no ordering a person can reason about, so this cannot
// be a separate step someone forgets.
func TestApplyRetiresTheLegacyTableInTheSameTransaction(t *testing.T) {
	run := runner.NewScripted()
	run.Respond(nftPath+" list ruleset", "table ip vantageos {\n}\n")
	fw := NewFirewall(stubRenderer{}, run, FirewallOptions{
		GenerationDir: t.TempDir(),
		Family:        "inet", Table: "securityhub",
		RetireFamily: "ip", RetireTable: "vantageos",
	})

	if err := fw.Apply(context.Background(), 1, "table inet securityhub {\n}\n"); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	var installed string
	for _, c := range nftInvocations(t, run) {
		if len(c.Args) == 2 && c.Args[0] == "-f" {
			installed = string(c.Stdin)
		}
	}
	if !strings.Contains(installed, "delete table ip vantageos") {
		t.Fatalf("the legacy table is not retired:\n%s", installed)
	}
	// In the same transaction, and before the replacement is defined.
	if strings.Index(installed, "delete table ip vantageos") >
		strings.Index(installed, "table inet securityhub {") {
		t.Error("the legacy table is retired after the replacement is defined")
	}
}
