//go:build linux

package linux

import (
	"context"
	"os"
	"time"

	"security-hub/internal/system"
	"security-hub/internal/system/runner"
)

// PreflightReporter is the real system.PreflightReporter: it probes binaries through the
// runner's allow-list, kernel modules and capabilities through /proc, and the configured
// integration paths through stat.
type PreflightReporter struct {
	run   *runner.Exec
	paths Paths
}

func NewPreflightReporter(run *runner.Exec, paths Paths) *PreflightReporter {
	return &PreflightReporter{run: run, paths: paths}
}

var _ system.PreflightReporter = (*PreflightReporter)(nil)

func (p *PreflightReporter) Preflight(ctx context.Context) (system.PreflightReport, error) {
	// Failed /proc reads degrade into named failing checks rather than an error: the report's
	// whole purpose is to describe a misbehaving host, so it must not refuse to render on one.
	statusText, statusErr := os.ReadFile("/proc/self/status")
	capMask, capErr := uint64(0), statusErr
	if statusErr == nil {
		capMask, capErr = ParseCapEff(string(statusText))
	}

	modulesText, _ := os.ReadFile("/proc/modules")
	modules := ParseModules(string(modulesText))

	pathExists := make(map[string]bool, 4)
	for _, path := range []string{
		p.paths.DnsmasqLeases, p.paths.SuricataEve, p.paths.HostapdControl,
		reservationDir(p.paths.DnsmasqReservations),
	} {
		if path == "" {
			continue
		}
		_, err := os.Stat(path)
		pathExists[path] = err == nil
	}

	report := system.PreflightReport{
		Backend: "linux",
		Checks:  BuildPreflightChecks(p.run.Allowed(), p.run.Missing(), modules, capMask, capErr, p.paths, pathExists),
	}
	report.Finalize(time.Now().UTC())
	return report, nil
}
