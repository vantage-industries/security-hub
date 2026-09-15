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

const eveTailBytes = 4 << 20

type Suricata struct {
	run     runner.Runner
	evePath string
}

func NewSuricata(run runner.Runner, evePath string) *Suricata {
	return &Suricata{run: run, evePath: evePath}
}

var _ system.SuricataReader = (*Suricata)(nil)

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

func (s *Suricata) Stats(ctx context.Context) (system.IDSStats, error) {
	raw, err := s.tail()
	if err != nil {
		return system.IDSStats{}, err
	}
	return ParseEveStats(raw), nil
}

func (s *Suricata) RecentEvents(ctx context.Context, since time.Time, limit int) ([]system.RawEvent, error) {
	raw, err := s.tail()
	if err != nil {
		return nil, err
	}
	return ParseEveTail(raw, since, limit), nil
}

func (s *Suricata) RecentTelemetry(ctx context.Context, since time.Time, limit int) ([]system.RawEvent, error) {
	raw, err := s.tail()
	if err != nil {
		return nil, err
	}
	return ParseEveTelemetry(raw, since, limit), nil
}

func (s *Suricata) tail() ([]byte, error) {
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
	return raw, nil
}
