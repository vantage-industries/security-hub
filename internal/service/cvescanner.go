package service

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"security-hub/internal/auth"
	"security-hub/internal/repository"
)

type CVEScanner struct {
	deps VulnerabilityDeps
	svc  *VulnerabilityService
	cfg  CVEScannerConfig

	kick chan struct{}
	done chan struct{}

	mu      sync.Mutex
	last    Sweep
	lastErr string
	started bool
}

type VulnerabilityDeps struct {
	Deps
}

type CVEScannerConfig struct {
	Interval time.Duration
	Batch    int
	Stale    time.Duration
}

func (c CVEScannerConfig) withDefaults() CVEScannerConfig {
	if c.Batch <= 0 {
		c.Batch = 10
	}
	if c.Stale <= 0 {
		c.Stale = c.Interval
	}
	return c
}

type Sweep struct {
	At      time.Time
	Due     int
	Scanned int
	Failed  int
	New     int
	Skipped int
}

type SweepStatus struct {
	Enabled bool
	Running bool
	Last    Sweep
	Error   string
}

func (s Sweep) Changed() bool { return s.Scanned > 0 || s.Failed > 0 }

func NewCVEScanner(deps Deps, svc *VulnerabilityService, cfg CVEScannerConfig) *CVEScanner {
	return &CVEScanner{
		deps: VulnerabilityDeps{deps}, svc: svc, cfg: cfg.withDefaults(),
		kick: make(chan struct{}, 1),
		done: make(chan struct{}),
	}
}

func (s *CVEScanner) Start(ctx context.Context) error {
	if s.cfg.Interval <= 0 {
		slog.InfoContext(ctx, "cve: the background sweep is disabled; devices are checked only "+
			"on demand through POST /devices/{id}/cve-scan")
		return nil
	}
	if s.deps.Vulnerability == nil {
		slog.WarnContext(ctx, "cve: no vulnerability catalogue is configured; no device will "+
			"ever be checked and an empty findings list means nothing")
		return nil
	}

	s.mu.Lock()
	s.started = true
	s.mu.Unlock()

	go s.run(ctx)
	return nil
}

func (s *CVEScanner) Stop(ctx context.Context) error {
	s.mu.Lock()
	started := s.started
	s.mu.Unlock()
	if !started {
		return nil
	}
	select {
	case <-s.done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("cve: sweep did not stop before the deadline: %w", ctx.Err())
	}
}

func (s *CVEScanner) Kick() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

func (s *CVEScanner) Status() SweepStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return SweepStatus{
		Enabled: s.cfg.Interval > 0,
		Running: s.started && !s.last.At.IsZero(),
		Last:    s.last,
		Error:   s.lastErr,
	}
}

const initialSweepDelay = time.Minute

func (s *CVEScanner) run(ctx context.Context) {
	defer close(s.done)

	ticker := time.NewTicker(s.cfg.Interval)
	defer ticker.Stop()

	first := time.NewTimer(initialSweepDelay)
	defer first.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-s.kick:
		case <-first.C:
		case <-ticker.C:
		}

		sweep, err := s.SweepOnce(ctx)

		s.mu.Lock()
		s.last = sweep
		s.lastErr = ""
		if err != nil {
			s.lastErr = err.Error()
		}
		s.mu.Unlock()

		if err != nil {
			slog.WarnContext(ctx, "cve: sweep incomplete", "error", err)
			continue
		}
		if sweep.Changed() {
			slog.InfoContext(ctx, "cve: sweep complete",
				"due", sweep.Due, "scanned", sweep.Scanned, "failed", sweep.Failed,
				"new_findings", sweep.New)
		}
	}
}

func (s *CVEScanner) SweepOnce(ctx context.Context) (Sweep, error) {
	sweep := Sweep{At: nowUTC()}
	if s.deps.Vulnerability == nil {
		return sweep, nil
	}

	due, err := repository.DevicesDueCVEScan(s.deps.DB.WithContext(ctx),
		nowUTC().Add(-s.cfg.Stale), s.cfg.Batch)
	if err != nil {
		return sweep, fmt.Errorf("select devices due a vulnerability check: %w", err)
	}
	sweep.Due = len(due)

	for _, device := range due {
		if ctx.Err() != nil {
			return sweep, ctx.Err()
		}
		if _, ok := BuildQuery(device); !ok {
			sweep.Skipped++
			continue
		}

		result, err := s.svc.Scan(ctx, device.ID, auth.SystemActor())
		if err != nil {
			sweep.Failed++
			slog.WarnContext(ctx, "cve: could not check a device against the catalogue",
				"device_id", device.ID, "error", err)
			continue
		}
		sweep.Scanned++
		sweep.New += result.New
	}
	return sweep, nil
}
