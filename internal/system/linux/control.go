//go:build linux

package linux

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"syscall"
	"time"

	"security-hub/internal/system"
	"security-hub/internal/system/runner"
)

const systemctlPath = "/usr/bin/systemctl"

type Controller struct {
	run      *runner.Exec
	hostname string
	dbPath   string
	version  string
}

func NewController(run *runner.Exec, hostname, dbPath, version string) *Controller {
	return &Controller{run: run, hostname: hostname, dbPath: dbPath, version: version}
}

var _ system.SystemController = (*Controller)(nil)

func (c *Controller) Info(ctx context.Context) (system.HostInfo, error) {
	now := time.Now().UTC()
	info := system.HostInfo{Version: c.version, Hostname: c.hostname, BootedAt: now}

	if raw, err := os.ReadFile("/proc/uptime"); err == nil {
		if seconds, err := ParseUptime(string(raw)); err == nil {
			info.Uptime = time.Duration(seconds * float64(time.Second))
			info.BootedAt = now.Add(-info.Uptime)
		}
	}
	if raw, err := os.ReadFile("/proc/loadavg"); err == nil {
		if load, err := ParseLoadAvg(string(raw)); err == nil {
			info.LoadAvg1 = load
		}
	}
	if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
		if total, available, err := ParseMemInfo(string(raw)); err == nil {
			info.MemTotal, info.MemFree = total, available
		}
	}

	var stat syscall.Statfs_t
	if err := syscall.Statfs(c.dbPath, &stat); err == nil {
		bsize := uint64(stat.Bsize)
		info.DiskTotal = stat.Blocks * bsize
		info.DiskFree = stat.Bavail * bsize
	}

	return info, nil
}

// Reboot tries systemd's orderly shutdown, then the syscall. On VantageOS the second one is the
// path that runs: `systemctl reboot` is a D-Bus call to logind, which authorises through polkit,
// and this image ships none by decision — so systemd denies every non-root caller with "Access
// denied". CAP_SYS_BOOT, which the unit already grants, authorises the syscall instead.
//
// systemd is still tried first because it is the only one that stops services and unmounts
// filesystems; LINUX_REBOOT_CMD_RESTART does neither, which is what the Sync() is for.
func (c *Controller) Reboot(ctx context.Context) error {
	syscall.Sync()
	_, err := c.run.Run(ctx, runner.Command{Path: systemctlPath, Args: []string{"reboot"}})
	if err == nil {
		return nil
	}

	slog.WarnContext(ctx, "reboot: systemd refused; falling back to the reboot syscall",
		"error", err)
	syscall.Sync()
	if rebootErr := syscall.Reboot(syscall.LINUX_REBOOT_CMD_RESTART); rebootErr != nil {
		return fmt.Errorf("reboot: systemd said %v; the syscall said %w", err, rebootErr)
	}
	return nil
}

func (c *Controller) FactoryReset(ctx context.Context) error {
	for _, path := range []string{c.dbPath, c.dbPath + "-wal", c.dbPath + "-shm"} {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("factory reset: remove %s: %w", path, err)
		}
	}
	slog.WarnContext(ctx, "factory reset: database removed, rebooting", "db_path", c.dbPath)
	return c.Reboot(ctx)
}
