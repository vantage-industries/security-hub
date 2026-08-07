package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"security-hub/internal/auth"
	"security-hub/internal/database"
	"security-hub/internal/models"
	"security-hub/internal/repository"
)

// SyncStatus is what a handler learns about convergence within its wait window.
type SyncStatus string

const (
	SyncApplied SyncStatus = "applied"
	SyncPending SyncStatus = "pending"
	SyncFailed  SyncStatus = "failed"
)

type SyncOutcome struct {
	Status            SyncStatus
	AppliedGeneration int
	Error             string // set when Status == SyncFailed
}

type ReconcilerConfig struct {
	// Wait bounds AwaitApplied for handler callers; the common case converges well inside it.
	Wait time.Duration
	// Interval is the periodic resync tick — the safety net that heals a missed kick or a
	// crash between commit and convergence.
	Interval time.Duration
	// Backoff is the retry schedule after a failed attempt; the last entry repeats.
	Backoff []time.Duration
}

func (c ReconcilerConfig) withDefaults() ReconcilerConfig {
	if c.Wait <= 0 {
		c.Wait = 2 * time.Second
	}
	if c.Interval <= 0 {
		c.Interval = 30 * time.Second
	}
	if len(c.Backoff) == 0 {
		c.Backoff = []time.Duration{500 * time.Millisecond, time.Second, 2 * time.Second,
			4 * time.Second, 8 * time.Second}
	}
	return c
}

// FirewallReconciler converges the kernel toward the database. Intent transactions bump the
// desired generation and commit; this single goroutine notices desired != applied, renders,
// applies, converges hostapd, and records the result. The database is the source of truth and
// the kernel is a rendered artifact — the reconciler is that sentence as a control loop, and
// it is also why a crash or power cut heals itself: whatever was in flight simply leaves
// desired > applied for the next tick.
//
// It deliberately never uses database.FromContext and never holds a connection while blocked:
// with SetMaxOpenConns(1), a system call inside a transaction would wedge every other write in
// the appliance (SYSTEM-INTEGRATION §1).
type FirewallReconciler struct {
	deps Deps
	cfg  ReconcilerConfig

	kick chan struct{} // buffered(1): a committed intent nudges the loop; bursts coalesce
	done chan struct{} // closed when run() exits

	// applyMu serialises every kernel mutation — the loop's converge pass and the synchronous
	// Rollback path. Single-threaded application is a property of this mutex, not of the
	// goroutine alone.
	applyMu sync.Mutex

	// In-memory mirror of the persisted state, for waiters. changed is closed and replaced on
	// every transition — a broadcast that needs no per-waiter registration.
	mu        sync.Mutex
	applied   int
	attempted int // highest target whose attempt finished, success or failure
	lastErr   string
	changed   chan struct{}
	started   bool
}

func NewFirewallReconciler(deps Deps, cfg ReconcilerConfig) *FirewallReconciler {
	return &FirewallReconciler{
		deps:    deps,
		cfg:     cfg.withDefaults(),
		kick:    make(chan struct{}, 1),
		done:    make(chan struct{}),
		changed: make(chan struct{}),
	}
}

// Start loads the persisted state into the mirror and spawns the loop. ctx cancellation is the
// stop signal.
func (r *FirewallReconciler) Start(ctx context.Context) error {
	state, err := repository.GetFirewallState(r.deps.DB)
	if err != nil {
		return fmt.Errorf("reconciler: load state: %w", err)
	}
	r.mu.Lock()
	r.applied = state.AppliedGeneration
	r.attempted = state.AppliedGeneration
	r.started = true
	r.mu.Unlock()

	go r.run(ctx)

	// A restart may sit on unconverged intent from before the crash; converge it now rather
	// than waiting out the first tick.
	r.Kick()
	return nil
}

// Stop waits for the loop to exit (its ctx must already be cancelled) or for the deadline.
func (r *FirewallReconciler) Stop(ctx context.Context) error {
	r.mu.Lock()
	started := r.started
	r.mu.Unlock()
	if !started {
		return nil
	}
	select {
	case <-r.done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("reconciler: did not stop before the deadline: %w", ctx.Err())
	}
}

// Kick nudges the loop after an intent commit. Non-blocking: a full channel means a pass is
// already pending, and level-triggered reconciliation makes a lost duplicate harmless.
func (r *FirewallReconciler) Kick() {
	select {
	case r.kick <- struct{}{}:
	default:
	}
}

func (r *FirewallReconciler) run(ctx context.Context) {
	defer close(r.done)

	ticker := time.NewTicker(r.cfg.Interval)
	defer ticker.Stop()

	retries := 0
	var retryTimer *time.Timer
	var retryC <-chan time.Time

	for {
		select {
		case <-ctx.Done():
			return
		case <-r.kick:
		case <-ticker.C:
		case <-retryC:
			retryC = nil
		}

		failed := r.reconcileOnce(ctx)
		if !failed {
			retries = 0
			continue
		}

		delay := r.cfg.Backoff[min(retries, len(r.cfg.Backoff)-1)]
		retries++
		if retryTimer == nil {
			retryTimer = time.NewTimer(delay)
			defer retryTimer.Stop()
		} else {
			retryTimer.Reset(delay)
		}
		retryC = retryTimer.C
	}
}

// reconcileOnce performs one convergence pass. Returns true when the pass attempted work and
// failed (arming the backoff); false when there was nothing to do or the pass succeeded.
func (r *FirewallReconciler) reconcileOnce(ctx context.Context) (failed bool) {
	state, err := repository.GetFirewallState(r.deps.DB.WithContext(ctx))
	if err != nil {
		slog.ErrorContext(ctx, "reconciler: load state", "error", err)
		return false // a DB read failure will be retried by the next tick, not the backoff
	}
	// Timed windows converge on every pass, including passes with no new intent. Their kernel
	// state has a life of its own — entries expire on the kernel's clock and vanish entirely
	// across a reboot — so gating them on a generation bump would mean the reconciler could
	// only ever repair drift it had caused itself. This is the cheap, idempotent half of the
	// loop: two set reads and whatever add/delete the difference calls for.
	r.applyMu.Lock()
	windowErr := r.convergeWindows(ctx)
	reservationErr := r.convergeReservations(ctx)
	r.applyMu.Unlock()
	if windowErr != nil {
		slog.ErrorContext(ctx, "reconciler: converge internet windows", "error", windowErr)
	}
	if reservationErr != nil {
		slog.ErrorContext(ctx, "reconciler: converge dhcp reservations", "error", reservationErr)
	}

	// Has something outside the API removed our ruleset? The generation counter cannot tell:
	// it records what this process did, not what is in the kernel now. The deployed vendor
	// script opens with `flush ruleset`, so one manual run erases everything while the counter
	// still reads "applied" — and the appliance would sit unprotected until a person noticed.
	installed := true
	if ok, err := r.deps.Firewall.Installed(ctx); err != nil {
		slog.ErrorContext(ctx, "reconciler: could not check whether the ruleset is installed",
			"error", err)
	} else {
		installed = ok
	}
	if !installed && state.AppliedGeneration > 0 {
		slog.WarnContext(ctx, "reconciler: the applied ruleset is gone from the kernel; "+
			"reinstalling", "generation", state.AppliedGeneration)
	}

	if installed && (state.RollbackHold || state.DesiredGeneration <= state.AppliedGeneration) {
		// No new intent for the ruleset itself. A window failure alone does not arm the
		// backoff: the next tick retries it anyway, and treating it as a generation failure
		// would record drift against a generation that is in fact applied.
		return false
	}
	// Snapshot the target: if intent bumps mid-pass, recording applied = target leaves
	// desired > applied and the next kick converges again — level-triggered by design.
	target := state.DesiredGeneration
	if target <= state.AppliedGeneration {
		// Reinstating a ruleset that was removed underneath us, not applying new intent.
		target = state.AppliedGeneration
	}

	firstFailureForTarget := state.LastError == "" || r.attemptedTarget() < target

	ruleset, err := r.deps.Firewall.Render(ctx)
	if err != nil {
		r.recordFailure(ctx, target, "render", err, firstFailureForTarget)
		return true
	}

	r.applyMu.Lock()
	err = r.deps.Firewall.Apply(ctx, target, ruleset)
	if err != nil {
		r.applyMu.Unlock()
		r.recordFailure(ctx, target, "firewall", err, firstFailureForTarget)
		return true
	}
	// Hostapd second, firewall first: a device must never be steered into a segment whose
	// ruleset is not yet installed. The whole desired mapping is declared every pass — loop
	// plus one reload — which is idempotent and exactly what the Step 7 linux implementation
	// (rewrite wpa_psk_file, HUP) will do.
	err = r.convergeHostapd(ctx)
	r.applyMu.Unlock()
	if err != nil {
		r.recordFailure(ctx, target, "hostapd", err, firstFailureForTarget)
		return true
	}
	// The apply replaced the table wholesale, which empties every set it declares — including
	// the timed-access sets. Refill them immediately rather than waiting for the next pass, or
	// every device holding a window loses its internet until the tick comes round.
	r.applyMu.Lock()
	if err := r.convergeWindows(ctx); err != nil {
		windowErr = err
	}
	r.applyMu.Unlock()

	// A window or reservation that could not be declared is reported against this generation,
	// since the operator's grant is part of what this pass was asked to make true.
	if windowErr != nil {
		r.recordFailure(ctx, target, "windows", windowErr, firstFailureForTarget)
		return true
	}
	if reservationErr != nil {
		r.recordFailure(ctx, target, "reservations", reservationErr, firstFailureForTarget)
		return true
	}

	if err := r.recordSuccess(ctx, target, ruleset, state.LastError != ""); err != nil {
		slog.ErrorContext(ctx, "reconciler: record success", "generation", target, "error", err)
		return true
	}
	// Confirming only after the generation is durably recorded is what makes the dead-man
	// switch meaningful: reaching this line proves the database is still writable and the
	// process still running, which a ruleset that severed the appliance would have prevented.
	r.deps.Firewall.Confirm(ctx, target)
	return false
}

func (r *FirewallReconciler) convergeHostapd(ctx context.Context) error {
	assignments, err := repository.ListPSKAssignments(r.deps.DB.WithContext(ctx))
	if err != nil {
		return fmt.Errorf("list psk assignments: %w", err)
	}
	if err := r.deps.Hostapd.SyncAssignments(ctx, assignments); err != nil {
		return fmt.Errorf("sync psk assignments: %w", err)
	}
	return nil
}

// convergeWindows makes the kernel's timed-access sets match the database's unexpired window
// rules. This is what makes "every rule lives in the database" literally true for a feature
// whose countdown is held in the kernel: the set is a cache of the rules, rebuilt from them.
//
// It is also the reboot story. Kernel sets do not survive a restart; the rules do. On the first
// pass after boot, every window still in its validity period is re-granted with the time it has
// *left*, not the duration it was originally given — so a reboot costs a device nothing and
// extends its access by nothing.
//
// Grants are re-asserted every pass rather than diffed. `nft add element` replaces a member, so
// re-asserting is idempotent, and re-asserting with the remaining lifetime keeps the kernel's
// countdown tracking the database's deadline instead of drifting away from it.
func (r *FirewallReconciler) convergeWindows(ctx context.Context) error {
	now := time.Now().UTC()

	desired, err := repository.ActiveInternetWindows(r.deps.DB.WithContext(ctx), now)
	if err != nil {
		return fmt.Errorf("load active internet windows: %w", err)
	}

	actual, err := r.deps.Windows.ActiveWindows(ctx)
	if err != nil {
		return fmt.Errorf("read granted internet windows: %w", err)
	}

	type key struct {
		vid uint
		ip  string
	}
	wanted := make(map[key]time.Time, len(desired))
	for _, w := range desired {
		wanted[key{w.VLANID, w.IPAddress}] = w.ExpiresAt
	}

	// Remove what the kernel holds and the database no longer justifies — a revoked window, or
	// one belonging to a device that has since moved segment.
	for _, granted := range actual {
		if _, ok := wanted[key{granted.VLANID, granted.IPAddress}]; ok {
			continue
		}
		if err := r.deps.Windows.RevokeInternetWindow(ctx, granted.VLANID, granted.IPAddress); err != nil {
			return fmt.Errorf("revoke window for %s in vlan %d: %w", granted.IPAddress, granted.VLANID, err)
		}
	}

	for k, expiresAt := range wanted {
		remaining := expiresAt.Sub(now)
		if remaining <= 0 {
			continue // expired between the query and here; the next pass drops the rule
		}
		if err := r.deps.Windows.GrantInternetWindow(ctx, k.vid, k.ip, remaining); err != nil {
			return fmt.Errorf("grant window for %s in vlan %d: %w", k.ip, k.vid, err)
		}
	}
	return nil
}

// convergeReservations declares dnsmasq's whole reservation set from the static leases in the
// database. Like the window sets, it is idempotent and cheap, and the implementation skips the
// write and the signal when nothing changed — so running it every pass costs a query and a
// string comparison, and buys self-healing against a file lost to a reflash or edited by hand.
func (r *FirewallReconciler) convergeReservations(ctx context.Context) error {
	reservations, err := repository.StaticReservations(r.deps.DB.WithContext(ctx))
	if err != nil {
		return fmt.Errorf("load static reservations: %w", err)
	}
	if err := r.deps.DHCP.SyncReservations(ctx, reservations); err != nil {
		return fmt.Errorf("sync dhcp reservations: %w", err)
	}
	return nil
}

// recordSuccess persists the generation row and the applied mark in one short transaction,
// then wakes the waiters. OnConflict DoNothing makes a crash between apply and record
// replayable: the second pass simply reuses the row.
func (r *FirewallReconciler) recordSuccess(ctx context.Context, target int, ruleset string, recovered bool) error {
	now := time.Now().UTC()

	var ruleCount int64
	if err := r.deps.DB.WithContext(ctx).Model(&models.FirewallRule{}).
		Scopes(repository.ActiveFirewallRules(now)).Count(&ruleCount).Error; err != nil {
		return fmt.Errorf("count active rules: %w", err)
	}

	sum := sha256.Sum256([]byte(ruleset))
	err := database.Tx(ctx, r.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		gen := models.FirewallGeneration{
			Generation: target, AppliedAt: now, RuleCount: int(ruleCount),
			Checksum: hex.EncodeToString(sum[:]), RenderedRuleset: ruleset,
		}
		if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&gen).Error; err != nil {
			return fmt.Errorf("persist generation: %w", err)
		}
		if err := repository.MarkFirewallApplied(tx, target, now); err != nil {
			return fmt.Errorf("mark applied: %w", err)
		}
		if recovered {
			// A success after a recorded failure is a recovery marker; steady-state successes
			// are deliberately not audited — they would double the audit volume of every
			// classify while saying nothing firewall_generations does not already say.
			details, err := auth.CanonicalJSON(map[string]any{"generation": target})
			if err != nil {
				return err
			}
			if _, err := r.deps.Audit.Append(txCtx, tx, auth.Entry{
				Action: "firewall.apply_result", ResourceType: "firewall_rule",
				ResourceID: fmt.Sprint(target), Result: models.AuditSuccess, Details: details,
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}

	r.mu.Lock()
	r.applied = target
	r.attempted = target
	r.lastErr = ""
	r.broadcastLocked()
	r.mu.Unlock()

	slog.InfoContext(ctx, "reconciler: converged", "generation", target, "rules", ruleCount)
	return nil
}

// recordFailure persists the attempt, audits the first failure per target (never the backoff
// retries — a dead hostapd must not flood the hash chain), and wakes the waiters.
func (r *FirewallReconciler) recordFailure(ctx context.Context, target int, phase string, cause error, firstForTarget bool) {
	now := time.Now().UTC()
	msg := fmt.Sprintf("%s: %v", phase, cause)

	if err := repository.MarkFirewallAttemptFailed(r.deps.DB.WithContext(ctx), now, msg); err != nil {
		slog.ErrorContext(ctx, "reconciler: mark attempt failed", "error", err)
	}
	if firstForTarget {
		details, err := auth.CanonicalJSON(map[string]any{
			"target_generation": target, "phase": phase, "error": cause.Error(),
		})
		if err == nil {
			err = database.Tx(ctx, r.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
				_, err := r.deps.Audit.Append(txCtx, tx, auth.Entry{
					Action: "firewall.apply_result", ResourceType: "firewall_rule",
					ResourceID: fmt.Sprint(target), Result: models.AuditFailure, Details: details,
				})
				return err
			})
		}
		if err != nil {
			slog.ErrorContext(ctx, "reconciler: audit failure entry", "error", err)
		}
	}

	r.mu.Lock()
	r.attempted = target
	r.lastErr = msg
	r.broadcastLocked()
	r.mu.Unlock()

	slog.ErrorContext(ctx, "reconciler: convergence failed",
		"generation", target, "phase", phase, "error", cause)
}

func (r *FirewallReconciler) attemptedTarget() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.attempted
}

func (r *FirewallReconciler) broadcastLocked() {
	close(r.changed)
	r.changed = make(chan struct{})
}

// AwaitApplied blocks until gen is applied, an attempt at (or past) gen fails, or ctx expires.
// A reconciler that was never started simply times out to pending — no hang, no panic.
func (r *FirewallReconciler) AwaitApplied(ctx context.Context, gen int) SyncOutcome {
	for {
		r.mu.Lock()
		switch {
		case r.applied >= gen:
			out := SyncOutcome{Status: SyncApplied, AppliedGeneration: r.applied}
			r.mu.Unlock()
			return out
		case r.lastErr != "" && r.attempted >= gen:
			out := SyncOutcome{Status: SyncFailed, AppliedGeneration: r.applied, Error: r.lastErr}
			r.mu.Unlock()
			return out
		}
		ch := r.changed
		applied := r.applied
		r.mu.Unlock()

		select {
		case <-ctx.Done():
			return SyncOutcome{Status: SyncPending, AppliedGeneration: applied}
		case <-ch:
		}
	}
}

// Rollback reinstalls generation and pins convergence there. The hold keeps the next tick from
// "healing" the operator's deliberate divergence; any subsequent intent bump clears it and
// convergence resumes — which is the honest reading of "the database is the source of truth":
// a rollback is visible drift, reported by GET /firewall/status, never a secret fork.
func (r *FirewallReconciler) Rollback(ctx context.Context, generation int) error {
	r.applyMu.Lock()
	defer r.applyMu.Unlock()

	if err := r.deps.Firewall.Rollback(ctx, generation); err != nil {
		return err
	}
	now := time.Now().UTC()
	if err := repository.MarkFirewallRolledBack(r.deps.DB.WithContext(ctx), generation, now); err != nil {
		return fmt.Errorf("mark rolled back: %w", err)
	}

	r.mu.Lock()
	r.applied = generation
	r.attempted = generation
	r.lastErr = ""
	r.broadcastLocked()
	r.mu.Unlock()
	return nil
}
