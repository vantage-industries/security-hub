//go:build linux

package linux

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"

	"security-hub/internal/system"
	"security-hub/internal/system/runner"
)

// dnsmasqUnit is signalled rather than restarted. dnsmasq re-reads its dhcp-hostsfile on
// SIGHUP; a restart would re-read the config too, and drop every active lease on the appliance
// to add one reservation.
const dnsmasqUnit = "dnsmasq.service"

// SyncReservations renders the reservation file from the given set and signals dnsmasq.
//
// The write is atomic — a temporary file in the same directory, then rename — because dnsmasq
// may read the file at any moment, and a partial write would silently drop the reservations
// below the truncation point.
//
// An unchanged set is not written and not signalled. The reconciler calls this on every pass,
// and re-signalling dnsmasq every thirty seconds to tell it nothing changed is both pointless
// and a way to mask a real change in the noise.
func (d *DHCP) SyncReservations(ctx context.Context, reservations []system.Reservation) error {
	if d.reservationPath == "" {
		return errors.New("no reservation file configured (system.paths.dnsmasq_reservations)")
	}

	rendered, err := RenderReservations(reservations)
	if err != nil {
		return err
	}

	current, err := os.ReadFile(d.reservationPath)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("read reservation file: %w", err)
	}
	if err == nil && string(current) == rendered {
		return nil
	}

	if err := writeFileAtomic(d.reservationPath, []byte(rendered), 0o644); err != nil {
		return err
	}
	slog.InfoContext(ctx, "dhcp: reservations rendered", "count", len(reservations), "path", d.reservationPath)

	// SIGHUP through systemd rather than a raw kill: it needs no PID file, no /proc scan, and
	// it fails loudly if the unit is not running instead of signalling whatever now holds that
	// PID.
	if _, err := d.run.Run(ctx, runner.Command{
		Path: systemctlPath,
		Args: []string{"kill", "-s", "HUP", dnsmasqUnit},
	}); err != nil {
		return fmt.Errorf("signal dnsmasq to re-read reservations: %w", err)
	}
	return nil
}

// writeFileAtomic writes via a same-directory temporary file and a rename, so a reader either
// sees the whole previous file or the whole new one. Same-directory matters: rename is only
// atomic within a filesystem.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temporary file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // no-op once the rename has succeeded

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write %s: %w", tmpName, err)
	}
	// Fsync before rename: without it a power cut can leave the rename durable and the contents
	// not, which on this appliance means an empty reservation file surviving a reboot.
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync %s: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close %s: %w", tmpName, err)
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		return fmt.Errorf("chmod %s: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename %s to %s: %w", tmpName, path, err)
	}
	return nil
}
