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

// Controller is the real system.SystemController. Info is pure /proc and statfs reads; Reboot
// and FactoryReset go through systemd. Both destructive operations are owner-gated,
// re-authenticated and audited by the caller — by the time a call reaches this type, the
// authority question is settled and the only job left is doing it.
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

// Info reads uptime, load, memory and disk figures from the kernel. A single unreadable
// source degrades that figure to zero rather than failing the whole status: the appliance
// describing itself imperfectly beats it refusing to.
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

	// statfs on the database path: the one filesystem whose fullness takes the appliance down.
	var stat syscall.Statfs_t
	if err := syscall.Statfs(c.dbPath, &stat); err == nil {
		bsize := uint64(stat.Bsize)
		info.DiskTotal = stat.Blocks * bsize
		info.DiskFree = stat.Bavail * bsize
	}

	return info, nil
}

// Reboot flushes filesystem buffers and asks systemd to reboot. Requires CAP_SYS_BOOT (or
// root); the preflight reports the grant as cap:sys_boot, so a refusal here is never a
// surprise.
func (c *Controller) Reboot(ctx context.Context) error {
	syscall.Sync()
	if _, err := c.run.Run(ctx, runner.Command{Path: systemctlPath, Args: []string{"reboot"}}); err != nil {
		return fmt.Errorf("reboot: %w", err)
	}
	return nil
}

// FactoryReset unlinks the database and its WAL sidecars, then reboots. The next boot
// AutoMigrates a fresh database, re-runs the seed and re-arms the setup token — which is
// exactly the factory state. Unlinking files this process still has open is safe: the data
// vanishes from the namespace now and from disk when the process exits into the reboot.
func (c *Controller) FactoryReset(ctx context.Context) error {
	for _, path := range []string{c.dbPath, c.dbPath + "-wal", c.dbPath + "-shm"} {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("factory reset: remove %s: %w", path, err)
		}
	}
	slog.WarnContext(ctx, "factory reset: database removed, rebooting", "db_path", c.dbPath)
	return c.Reboot(ctx)
}
