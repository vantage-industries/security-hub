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
func (stubRenderer) Rollback(context.Context, int) error      { return nil }

var _ system.FirewallRenderer = stubRenderer{}

func newTestFirewall(t *testing.T, window time.Duration) (*Firewall, *runner.Scripted) {
	t.Helper()
	run := runner.NewScripted()
	run.Respond(nftPath+" list ruleset", "table inet securityhub {\n\t# previous\n}\n")
	return NewFirewall(stubRenderer{}, run, t.TempDir(), window), run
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
	if string(applied.Stdin) != ruleset {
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
	last := nftInvocations(t, run)[len(nftInvocations(t, run))-1]
	if string(last.Stdin) != gen2 {
		t.Errorf("rollback replayed %q, want the recorded generation 2", string(last.Stdin))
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
