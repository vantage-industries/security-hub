//go:build linux

package linux

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"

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
