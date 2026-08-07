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

const dnsmasqUnit = "dnsmasq.service"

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

	if _, err := d.run.Run(ctx, runner.Command{
		Path: systemctlPath,
		Args: []string{"kill", "-s", "HUP", dnsmasqUnit},
	}); err != nil {
		return fmt.Errorf("signal dnsmasq to re-read reservations: %w", err)
	}
	return nil
}
