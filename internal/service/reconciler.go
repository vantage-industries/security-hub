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
	Wait     time.Duration
	Interval time.Duration
	Backoff  []time.Duration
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

type FirewallReconciler struct {
	deps Deps
	cfg  ReconcilerConfig

	kick    chan struct{} // buffered(1): a committed intent nudges the loop; bursts coalesce
	done    chan struct{} // closed when run() exits
	applyMu sync.Mutex

	deauthAt  map[string]time.Time
	mu        sync.Mutex
	applied   int
	attempted int // highest target whose attempt finished, success or failure
	lastErr   string
	changed   chan struct{}
	started   bool
}

func NewFirewallReconciler(deps Deps, cfg ReconcilerConfig) *FirewallReconciler {
	return &FirewallReconciler{
		deps:     deps,
		cfg:      cfg.withDefaults(),
		kick:     make(chan struct{}, 1),
		done:     make(chan struct{}),
		changed:  make(chan struct{}),
		deauthAt: make(map[string]time.Time),
	}
}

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

	r.Kick()
	return nil
}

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

func (r *FirewallReconciler) reconcileOnce(ctx context.Context) (failed bool) {
	if err := r.armSetupWindows(ctx); err != nil {
		slog.ErrorContext(ctx, "reconciler: arm setup windows", "error", err)
	}

	state, err := repository.GetFirewallState(r.deps.DB.WithContext(ctx))
	if err != nil {
		slog.ErrorContext(ctx, "reconciler: load state", "error", err)
		return false // a DB read failure will be retried by the next tick, not the backoff
	}
	r.applyMu.Lock()
	windowErr := r.convergeWindows(ctx)
	reservationErr := r.convergeReservations(ctx)
	blocklistErr := r.convergeBlockedDomains(ctx)
	r.applyMu.Unlock()
	if blocklistErr != nil {
		slog.ErrorContext(ctx, "reconciler: converge dns blocklist", "error", blocklistErr)
	}
	if windowErr != nil {
		slog.ErrorContext(ctx, "reconciler: converge internet windows", "error", windowErr)
	}
	if reservationErr != nil {
		slog.ErrorContext(ctx, "reconciler: converge dhcp reservations", "error", reservationErr)
	} else {
		r.forceRequestedRenewals(ctx)
	}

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
		r.applyMu.Lock()
		err := r.convergeHostapd(ctx)
		r.applyMu.Unlock()
		if err != nil {
			slog.ErrorContext(ctx, "reconciler: converge hostapd", "error", err)
		}
		return false
	}
	target := state.DesiredGeneration
	if target <= state.AppliedGeneration {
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
	err = r.convergeHostapd(ctx)
	r.applyMu.Unlock()
	if err != nil {
		r.recordFailure(ctx, target, "hostapd", err, firstFailureForTarget)
		return true
	}
	r.applyMu.Lock()
	if err := r.convergeWindows(ctx); err != nil {
		windowErr = err
	}
	r.applyMu.Unlock()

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

	want := make(map[string]uint, len(assignments))
	for _, a := range assignments {
		want[a.PSKID] = a.VLANID
	}
	r.deauthMisplaced(ctx, want)
	return nil
}

func (r *FirewallReconciler) forceRequestedRenewals(ctx context.Context) {
	pending, err := repository.DevicesAwaitingRenewal(r.deps.DB.WithContext(ctx))
	if err != nil {
		slog.ErrorContext(ctx, "reconciler: load devices awaiting a renewal", "error", err)
		return
	}
	if len(pending) == 0 {
		return
	}

	stations, err := r.deps.Hostapd.ConnectedStations(ctx)
	if err != nil {
		slog.WarnContext(ctx, "reconciler: could not read the station table; a requested renewal "+
			"waits for the next pass", "error", err)
		return
	}
	byPSK := make(map[string][]string, len(stations))
	for _, st := range stations {
		if st.PSKID != "" && st.MAC != "" {
			byPSK[st.PSKID] = append(byPSK[st.PSKID], st.MAC)
		}
	}

	for _, dev := range pending {
		if dev.HeldIP == dev.ReservedIP {
			r.clearRenewal(ctx, dev.DeviceID)
			continue
		}
		for _, mac := range byPSK[dev.PSKID] {
			if err := r.deps.Hostapd.Deauthenticate(ctx, mac); err != nil {
				slog.WarnContext(ctx, "reconciler: deauthenticate for a reservation",
					"mac", mac, "error", err)
				continue
			}
			r.deauthAt[mac] = time.Now().UTC()
			slog.InfoContext(ctx, "reconciler: station deauthenticated to take up its reservation",
				"mac", mac, "device_id", dev.DeviceID, "reserved", dev.ReservedIP,
				"held", dev.HeldIP)
		}
		r.clearRenewal(ctx, dev.DeviceID)
	}
}

func (r *FirewallReconciler) clearRenewal(ctx context.Context, deviceID string) {
	if err := repository.ClearRenewalRequest(r.deps.DB.WithContext(ctx), deviceID); err != nil {
		slog.ErrorContext(ctx, "reconciler: clear renewal request",
			"device_id", deviceID, "error", err)
	}
}

const deauthCooldown = 90 * time.Second

func (r *FirewallReconciler) deauthMisplaced(ctx context.Context, want map[string]uint) {
	stations, err := r.deps.Hostapd.ConnectedStations(ctx)
	if err != nil {
		slog.WarnContext(ctx, "reconciler: could not read the station table; a misplaced "+
			"station keeps its old segment until the next pass", "error", err)
		return
	}

	now := time.Now().UTC()
	for mac, at := range r.deauthAt {
		if now.Sub(at) >= deauthCooldown {
			delete(r.deauthAt, mac)
		}
	}

	for _, st := range stations {
		vid, known := want[st.PSKID]
		if !known || st.VLANID == 0 || st.VLANID == vid {
			continue
		}
		if _, cooling := r.deauthAt[st.MAC]; cooling {
			continue
		}
		if err := r.deps.Hostapd.Deauthenticate(ctx, st.MAC); err != nil {
			slog.WarnContext(ctx, "reconciler: deauthenticate a misplaced station",
				"mac", st.MAC, "error", err)
			continue
		}
		r.deauthAt[st.MAC] = now
		slog.InfoContext(ctx, "reconciler: station deauthenticated to pick up its new segment",
			"mac", st.MAC, "psk_id", st.PSKID, "station_vlan", st.VLANID, "assigned_vlan", vid)
	}
}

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

func (r *FirewallReconciler) convergeBlockedDomains(ctx context.Context) error {
	domains, err := repository.BlockedDomainNames(r.deps.DB.WithContext(ctx))
	if err != nil {
		return fmt.Errorf("load blocked domains: %w", err)
	}
	if err := r.deps.DHCP.SyncBlockedDomains(ctx, domains); err != nil {
		return fmt.Errorf("sync dns blocklist: %w", err)
	}
	return nil
}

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
