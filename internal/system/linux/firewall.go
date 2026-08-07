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

const nftPath = "/usr/sbin/nft"

type Firewall struct {
	system.FirewallRenderer

	run  runner.Runner
	opts FirewallOptions

	mu    sync.Mutex
	armed *deadMan
}

type FirewallOptions struct {
	GenerationDir string
	ConfirmWindow time.Duration

	Family, Table             string
	RetireFamily, RetireTable string
}

type deadMan struct {
	generation int
	previous   string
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

func (f *Firewall) transaction(ruleset string) string {
	var b strings.Builder
	if f.opts.RetireTable != "" {
		fmt.Fprintf(&b, "table %s %s\n", f.opts.RetireFamily, f.opts.RetireTable)
		fmt.Fprintf(&b, "delete table %s %s\n", f.opts.RetireFamily, f.opts.RetireTable)
	}
	fmt.Fprintf(&b, "table %s %s\n", f.opts.Family, f.opts.Table)
	fmt.Fprintf(&b, "delete table %s %s\n", f.opts.Family, f.opts.Table)
	b.WriteString(ruleset)
	return b.String()
}

var _ system.FirewallRenderer = (*Firewall)(nil)

func (f *Firewall) Apply(ctx context.Context, generation int, ruleset string) error {
	previous, err := f.currentRuleset(ctx)
	if err != nil {
		return err
	}

	if err := f.saveGeneration(generation, ruleset); err != nil {
		return err
	}

	transaction := f.transaction(ruleset)

	if _, err := f.run.Run(ctx, runner.Command{
		Path: nftPath, Args: []string{"-c", "-f", "-"}, Stdin: []byte(transaction),
	}); err != nil {
		return fmt.Errorf("generation %d did not pass nft -c: %w", generation, err)
	}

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

func (f *Firewall) restore(generation int, previous string) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	slog.ErrorContext(ctx, "firewall: generation was not confirmed within the window; "+
		"restoring the previous ruleset. The applied ruleset most likely severed the "+
		"management path", "generation", generation)

	if previous == "" {
		if _, err := f.run.Run(ctx, runner.Command{
			Path: nftPath, Args: []string{"delete", "table", f.opts.Family, f.opts.Table},
		}); err != nil {
			slog.ErrorContext(ctx, "firewall: could not flush the unconfirmed table", "error", err)
		}
		return
	}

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

func (f *Firewall) Installed(ctx context.Context) (bool, error) {
	_, err := f.run.Run(ctx, runner.Command{
		Path: nftPath, Args: []string{"list", "table", f.opts.Family, f.opts.Table},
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

	f.mu.Lock()
	if f.armed != nil {
		f.armed.timer.Stop()
		f.armed = nil
	}
	f.mu.Unlock()

	slog.WarnContext(ctx, "firewall: rolled back", "generation", generation)
	return nil
}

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
