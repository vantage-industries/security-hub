package linux

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"security-hub/internal/system"
	"security-hub/internal/system/runner"
)

// nftPath is the nft binary. Declared here rather than in a build-tagged file so the applier —
// which is pure Go, with no Linux-only API in it — compiles and is tested on the development
// host too. Only its *use* is Linux-specific.
const nftPath = "/usr/sbin/nft"

// Firewall is the real system.FirewallRenderer. Render is inherited from the shared renderer;
// this type owns only the application of a rendered ruleset to the kernel.
//
// This is the highest-blast-radius operation in the product. The appliance is router, access
// point and firewall at once, so a ruleset that drops the management path takes away both the
// network and the means of repairing it. Three things stand between a bad render and that
// outcome:
//
//  1. `nft -f` replaces the table atomically. There is no window in which half a ruleset is
//     live, and a syntactically invalid ruleset is rejected whole, changing nothing.
//  2. Every applied generation is written to disk before it is applied, so Rollback is a replay
//     of a file rather than a re-derivation from a database that may since have moved on.
//  3. The dead-man switch: an applied generation is automatically restored to its predecessor
//     unless something confirms it within a deadline. An operator who locks themselves out
//     stops confirming by construction — they cannot reach the API — and the appliance undoes
//     the change on their behalf.
type Firewall struct {
	system.FirewallRenderer // Render, from the shared renderer

	run  runner.Runner
	opts FirewallOptions

	mu    sync.Mutex
	armed *deadMan
}

// FirewallOptions configures the applier.
type FirewallOptions struct {
	GenerationDir string
	ConfirmWindow time.Duration

	// Family and Table name the table the rendered ruleset defines, so Apply can replace it
	// atomically rather than merging into whatever happens to be there already.
	Family, Table string

	// RetireFamily and RetireTable name a legacy table deleted in the same nft transaction as
	// the applied ruleset. Two rulesets registered at the same netfilter hooks are evaluated
	// with no ordering a person can reason about, so the placeholder goes in the same breath as
	// its replacement rather than as a separate step someone can forget. Empty retires nothing.
	RetireFamily, RetireTable string
}

// deadMan is an applied-but-unconfirmed generation and the timer that will undo it.
type deadMan struct {
	generation int
	previous   string // the ruleset to restore; empty means there was nothing before
	timer      *time.Timer
}

func NewFirewall(renderer system.FirewallRenderer, run runner.Runner, opts FirewallOptions) *Firewall {
	if opts.Family == "" {
		opts.Family = "inet"
	}
	if opts.Table == "" {
		opts.Table = "securityhub"
	}
	return &Firewall{FirewallRenderer: renderer, run: run, opts: opts}
}

// transaction wraps a rendered table in the atomic replace idiom.
//
// The bare `table` line creates it if absent, so the `delete` that follows cannot fail on a
// fresh appliance; the delete then removes whatever was there, and the rendered body defines it
// anew. nft executes the whole file as one transaction, so there is no instant at which the
// appliance is running half a ruleset.
//
// Deleting rather than flushing is deliberate. A flush would leave behind chains and sets the
// new ruleset no longer declares, and those would go on matching traffic that nobody could
// account for by reading the current configuration.
func (f *Firewall) transaction(ruleset string) string {
	var b strings.Builder
	if f.opts.RetireTable != "" {
		// Same idiom, so retiring a table that is already gone is not an error.
		fmt.Fprintf(&b, "table %s %s\n", f.opts.RetireFamily, f.opts.RetireTable)
		fmt.Fprintf(&b, "delete table %s %s\n", f.opts.RetireFamily, f.opts.RetireTable)
	}
	fmt.Fprintf(&b, "table %s %s\n", f.opts.Family, f.opts.Table)
	fmt.Fprintf(&b, "delete table %s %s\n", f.opts.Family, f.opts.Table)
	b.WriteString(ruleset)
	return b.String()
}

var _ system.FirewallRenderer = (*Firewall)(nil)

// Apply installs ruleset as generation, atomically, and arms the dead-man switch.
//
// The ruleset is written to disk *before* it is applied. A crash between the write and the
// apply leaves an unapplied file, which is harmless; a crash between the apply and the write
// would leave a live ruleset with no recorded way back, which is not.
func (f *Firewall) Apply(ctx context.Context, generation int, ruleset string) error {
	previous, err := f.currentRuleset(ctx)
	if err != nil {
		return err
	}

	if err := f.saveGeneration(generation, ruleset); err != nil {
		return err
	}

	transaction := f.transaction(ruleset)

	// Syntax-check before installing. `nft -c` parses and validates the whole transaction
	// without touching the kernel, so a malformed render is caught here — where it is a failed
	// generation the reconciler retries — rather than by the dead-man switch a minute later,
	// which would mean the appliance had already spent that minute under a bad ruleset.
	if _, err := f.run.Run(ctx, runner.Command{
		Path: nftPath, Args: []string{"-c", "-f", "-"}, Stdin: []byte(transaction),
	}); err != nil {
		return fmt.Errorf("generation %d did not pass nft -c: %w", generation, err)
	}

	// nft reads the ruleset from stdin rather than argv: a ruleset is far larger than an argv
	// limit, and /proc/<pid>/cmdline is world-readable.
	if _, err := f.run.Run(ctx, runner.Command{
		Path:  nftPath,
		Args:  []string{"-f", "-"},
		Stdin: []byte(transaction),
	}); err != nil {
		return fmt.Errorf("nft -f (generation %d): %w", generation, err)
	}

	f.arm(generation, previous)
	slog.InfoContext(ctx, "firewall: ruleset applied, awaiting confirmation",
		"generation", generation, "confirm_within", f.opts.ConfirmWindow)
	return nil
}

// Confirm cancels the dead-man switch for generation, making it permanent. The reconciler calls
// this once it has recorded the generation as applied — which it can only do if the database is
// still reachable, which on this appliance means the ruleset did not strand it.
func (f *Firewall) Confirm(ctx context.Context, generation int) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.armed == nil || f.armed.generation != generation {
		return
	}
	f.armed.timer.Stop()
	f.armed = nil
	slog.InfoContext(ctx, "firewall: generation confirmed", "generation", generation)
}

// arm schedules the automatic restore. Re-arming cancels any previous timer: only the most
// recent apply is ever in question, and an older one is by definition already superseded.
func (f *Firewall) arm(generation int, previous string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.armed != nil {
		f.armed.timer.Stop()
	}
	if f.opts.ConfirmWindow <= 0 {
		f.armed = nil
		return
	}

	gen, prev := generation, previous
	f.armed = &deadMan{
		generation: generation,
		previous:   previous,
		timer: time.AfterFunc(f.opts.ConfirmWindow, func() {
			f.restore(gen, prev)
		}),
	}
}

// restore puts the previous ruleset back after an unconfirmed apply.
//
// It runs on its own background context, deliberately: the request that applied the ruleset is
// long gone, and if the new ruleset stranded the appliance there is no request left to inherit
// a deadline from.
func (f *Firewall) restore(generation int, previous string) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	slog.ErrorContext(ctx, "firewall: generation was not confirmed within the window; "+
		"restoring the previous ruleset. The applied ruleset most likely severed the "+
		"management path", "generation", generation)

	if previous == "" {
		// Nothing was running before, so removing our own table returns the appliance to where
		// it started.
		if _, err := f.run.Run(ctx, runner.Command{
			Path: nftPath, Args: []string{"delete", "table", f.opts.Family, f.opts.Table},
		}); err != nil {
			slog.ErrorContext(ctx, "firewall: could not flush the unconfirmed table", "error", err)
		}
		return
	}

	// Restore the WHOLE previous ruleset, not just our own table.
	//
	// The apply transaction may have retired a legacy table alongside installing ours, and that
	// deletion is as much a part of what needs undoing as the installation is. Deleting only
	// our table would leave the appliance with neither — no filter chains and no masquerade,
	// which is strictly worse than the ruleset that failed to be confirmed. `previous` is a
	// full `nft list ruleset` dump, so flushing and replaying it puts back exactly what was
	// running, retired tables included.
	restore := "flush ruleset\n" + previous
	if _, err := f.run.Run(ctx, runner.Command{
		Path: nftPath, Args: []string{"-f", "-"}, Stdin: []byte(restore),
	}); err != nil {
		slog.ErrorContext(ctx, "firewall: restoring the previous ruleset failed; "+
			"the appliance may be unreachable and needs physical access", "error", err)
		return
	}

	f.mu.Lock()
	f.armed = nil
	f.mu.Unlock()
}

// Installed asks the kernel whether our table is still there.
//
// This is the appliance's defence against being disarmed by something that is not the API. The
// deployed vendor script opens with `flush ruleset`, so a single manual run — or one boot with
// that unit enabled — erases the rendered ruleset entirely while the generation counter goes on
// claiming it is applied. Without this check the appliance would sit unprotected until a person
// happened to look.
func (f *Firewall) Installed(ctx context.Context) (bool, error) {
	_, err := f.run.Run(ctx, runner.Command{
		Path: nftPath, Args: []string{"list", "table", f.opts.Family, f.opts.Table},
		// A missing table is the answer this asks for, not a fault.
		Quiet: true,
	})
	if err == nil {
		return true, nil
	}
	var exitErr *runner.ExitError
	if errors.As(err, &exitErr) {
		return false, nil
	}
	return false, fmt.Errorf("check whether the ruleset is installed: %w", err)
}

// Rollback replays a recorded generation. The file on disk is the authority, not a re-render:
// the database may have moved on since, and "put back exactly what was running" is the only
// useful meaning of a rollback during an incident.
func (f *Firewall) Rollback(ctx context.Context, generation int) error {
	ruleset, err := f.loadGeneration(generation)
	if err != nil {
		return err
	}
	if _, err := f.run.Run(ctx, runner.Command{
		Path: nftPath, Args: []string{"-f", "-"}, Stdin: []byte(f.transaction(ruleset)),
	}); err != nil {
		return fmt.Errorf("nft -f (rollback to generation %d): %w", generation, err)
	}

	// A rollback is a deliberate operator action taken while looking at the appliance, so it
	// disarms rather than re-arming: the thing the switch protects against is exactly what the
	// operator is doing on purpose.
	f.mu.Lock()
	if f.armed != nil {
		f.armed.timer.Stop()
		f.armed = nil
	}
	f.mu.Unlock()

	slog.WarnContext(ctx, "firewall: rolled back", "generation", generation)
	return nil
}

// currentRuleset captures what is running now, so an unconfirmed apply has something to return
// to. A failure here is not fatal — a first-ever apply has nothing to capture — but it does
// mean the dead-man switch can only flush rather than restore.
func (f *Firewall) currentRuleset(ctx context.Context) (string, error) {
	res, err := f.run.Run(ctx, runner.Command{Path: nftPath, Args: []string{"list", "ruleset"}})
	if err != nil {
		var exitErr *runner.ExitError
		if errors.As(err, &exitErr) {
			return "", nil
		}
		return "", fmt.Errorf("capture the current ruleset before applying: %w", err)
	}
	return res.Stdout, nil
}

func (f *Firewall) generationPath(generation int) string {
	return filepath.Join(f.opts.GenerationDir, fmt.Sprintf("generation-%d.nft", generation))
}

func (f *Firewall) saveGeneration(generation int, ruleset string) error {
	if err := os.MkdirAll(f.opts.GenerationDir, 0o750); err != nil {
		return fmt.Errorf("create the generation directory: %w", err)
	}
	return writeFileAtomic(f.generationPath(generation), []byte(ruleset), 0o640)
}

func (f *Firewall) loadGeneration(generation int) (string, error) {
	raw, err := os.ReadFile(f.generationPath(generation))
	if errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("generation %d has no recorded ruleset to replay", generation)
	}
	if err != nil {
		return "", fmt.Errorf("read generation %d: %w", generation, err)
	}
	return string(raw), nil
}
