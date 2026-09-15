package mock

import (
	"context"
	"time"

	"security-hub/internal/system"
)

// PreflightReporter is the mock system.PreflightReporter. It probes nothing: the mock backend
// simulates every capability, so the honest report is a single check saying exactly that,
// rather than a fabricated list of binaries this host was never asked for.
type PreflightReporter struct{}

func NewPreflightReporter() *PreflightReporter { return &PreflightReporter{} }

var _ system.PreflightReporter = (*PreflightReporter)(nil)

func (p *PreflightReporter) Preflight(ctx context.Context) (system.PreflightReport, error) {
	report := system.PreflightReport{
		Backend: "mock",
		Checks: []system.PreflightCheck{
			{
				Name: "mock", Kind: "backend", OK: true,
				Detail: "mock backend simulates every capability; nothing was probed",
			},
		},
	}
	report.Finalize(time.Now().UTC())
	return report, nil
}
