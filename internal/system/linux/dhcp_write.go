//go:build linux

package linux

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"syscall"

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

	if err := d.signalDnsmasq(ctx); err != nil {
		return fmt.Errorf("signal dnsmasq to re-read reservations: %w", err)
	}
	return nil
}

func (d *DHCP) SyncBlockedDomains(ctx context.Context, domains []string) error {
	if d.blocklistPath == "" {
		return errors.New("no blocklist file configured (system.paths.dnsmasq_blocklist)")
	}

	rendered, skipped := RenderBlockedDomains(domains)
	for _, name := range skipped {
		slog.WarnContext(ctx, "dhcp: blocked domain is not a valid hostname; not rendered", "domain", name)
	}

	current, err := os.ReadFile(d.blocklistPath)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("read blocklist file: %w", err)
	}
	if err == nil && string(current) == rendered {
		return nil
	}

	if err := writeFileAtomic(d.blocklistPath, []byte(rendered), 0o644); err != nil {
		return err
	}
	slog.InfoContext(ctx, "dns: blocklist rendered", "count", len(domains)-len(skipped), "path", d.blocklistPath)

	if err := d.signalDnsmasq(ctx); err != nil {
		return fmt.Errorf("signal dnsmasq to re-read the blocklist: %w", err)
	}
	return nil
}

func (d *DHCP) signalDnsmasq(ctx context.Context) error {
	direct := d.signalPID()
	if direct == nil {
		return nil
	}

	if _, err := d.run.Run(ctx, runner.Command{
		Path: systemctlPath,
		Args: []string{"kill", "-s", "HUP", dnsmasqUnit},
	}); err != nil {
		return fmt.Errorf("%w (pidfile route: %v)", err, direct)
	}
	return nil
}

func (d *DHCP) signalPID() error {
	if d.pidPath == "" {
		return errors.New("no pidfile configured (system.paths.dnsmasq_pid)")
	}

	raw, err := os.ReadFile(d.pidPath)
	if err != nil {
		return fmt.Errorf("read dnsmasq pidfile %s: %w", d.pidPath, err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 1 {
		return fmt.Errorf("dnsmasq pidfile %s holds %q, not a pid", d.pidPath, strings.TrimSpace(string(raw)))
	}
	if err := syscall.Kill(pid, syscall.SIGHUP); err != nil {
		return fmt.Errorf("SIGHUP pid %d: %w", pid, err)
	}
	return nil
}
