//go:build linux

package linux

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"time"

	"security-hub/internal/system"
	"security-hub/internal/system/runner"
)

const suricataPath = "/usr/bin/suricata"

// eveTailBytes bounds how much of eve.json one RecentEvents call will read. 512 KiB from the
// end covers far more events than any caller's limit while keeping the read constant-cost on a
// log that grows without rotation guarantees.
const eveTailBytes = 512 << 10

// Suricata is the real system.SuricataReader: service state via systemctl, version via
// --build-info, events by tailing eve.json. Read-only per Step 4 — nothing here writes to,
// signals or reconfigures the IDS.
type Suricata struct {
	run     runner.Runner
	evePath string
}

// NewSuricata builds a Suricata reading events from evePath.
func NewSuricata(run runner.Runner, evePath string) *Suricata {
	return &Suricata{run: run, evePath: evePath}
}

var _ system.SuricataReader = (*Suricata)(nil)

// Status probes the suricata unit through systemctl and, only when it is active, asks the
// binary for its version. A failed systemctl probe renders as a not-running service carrying
// the reason in LastError rather than an error — GET /system/status must describe a broken
// IDS, not fail because of one. A failed --build-info merely leaves Version empty.
func (s *Suricata) Status(ctx context.Context) (system.ServiceStatus, error) {
	status := system.ServiceStatus{Name: "suricata"}

	res, err := s.run.Run(ctx, runner.Command{
		Path: systemctlPath,
		Args: []string{"show", "suricata", "--property=ActiveState,UnitFileState,ActiveEnterTimestamp"},
	})
	if err != nil {
		status.LastError = err.Error()
		return status, nil
	}

	status.Running, status.Enabled, status.Since = ParseSystemctlShow(res.Stdout)

	if status.Running {
		if build, err := s.run.Run(ctx, runner.Command{Path: suricataPath, Args: []string{"--build-info"}}); err == nil {
			status.Version = ParseSuricataVersion(build.Stdout)
		}
	}
	return status, nil
}

// RecentEvents reads at most the last eveTailBytes of eve.json and shallow-parses the tail,
// newest last. A missing file is not an error: before Suricata has logged anything — or while
// it is stopped — there simply are no events.
func (s *Suricata) RecentEvents(ctx context.Context, since time.Time, limit int) ([]system.RawEvent, error) {
	f, err := os.Open(s.evePath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("open eve log %s: %w", s.evePath, err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat eve log %s: %w", s.evePath, err)
	}

	var offset int64
	if info.Size() > eveTailBytes {
		offset = info.Size() - eveTailBytes
	}
	raw := make([]byte, info.Size()-offset)
	if _, err := f.ReadAt(raw, offset); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("read eve log %s: %w", s.evePath, err)
	}

	return ParseEveTail(raw, since, limit), nil
}
