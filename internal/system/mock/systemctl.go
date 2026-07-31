package mock

import (
	"context"
	"log/slog"
	"time"

	"security-hub/internal/system"
)

// SystemController is the mock system.SystemController (DECISIONS.md A24). Both destructive
// operations are owner-only and re-authenticated at the handler layer; here they only log, since
// CLAUDE.md 14 forbids invoking a real command under any circumstance, mock or not.
type SystemController struct {
	hostname string
	bootedAt time.Time
}

// NewSystemController builds a SystemController. bootedAt is fixed at construction time so
// Info's Uptime advances realistically for the life of the process, rather than reporting a
// constant.
func NewSystemController(hostname string) *SystemController {
	return &SystemController{hostname: hostname, bootedAt: time.Now().UTC()}
}

var _ system.SystemController = (*SystemController)(nil)

// FactoryReset never wipes anything. It only logs that it was asked to.
func (c *SystemController) FactoryReset(ctx context.Context) error {
	// TODO(system): wipe persistent state and restore config.yaml defaults, then reboot — as an
	// in-process, privilege-checked sequence, never a shelled-out script (CLAUDE.md 14).
	slog.WarnContext(ctx, "mock systemctl: factory reset requested (no-op)")
	return nil
}

// Reboot never reboots anything. It only logs that it was asked to.
func (c *SystemController) Reboot(ctx context.Context) error {
	// TODO(system): request a reboot through the appropriate privileged helper (e.g. `systemctl
	// reboot` invoked by a narrowly scoped setuid helper, not this process directly).
	slog.WarnContext(ctx, "mock systemctl: reboot requested (no-op)")
	return nil
}

// Info returns plausible synthetic host figures, for GET /system/status (DECISIONS.md A37).
func (c *SystemController) Info(ctx context.Context) (system.HostInfo, error) {
	// TODO(system): read /proc/loadavg, /proc/meminfo, statfs on the data partition, and
	// /etc/os-release for the real figures.
	const (
		gib = 1024 * 1024 * 1024
		mib = 1024 * 1024
	)
	return system.HostInfo{
		Version:   "0.1.0-mock",
		Hostname:  c.hostname,
		BootedAt:  c.bootedAt,
		Uptime:    time.Since(c.bootedAt),
		LoadAvg1:  0.12,
		MemTotal:  1 * gib,
		MemFree:   620 * mib,
		DiskTotal: 29 * gib,
		DiskFree:  21 * gib,
	}, nil
}
