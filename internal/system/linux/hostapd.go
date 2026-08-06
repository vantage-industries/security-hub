//go:build linux

package linux

import (
	"context"
	"fmt"
	"time"

	"security-hub/internal/system"
	"security-hub/internal/system/runner"
)

const hostapdCliPath = "/usr/sbin/hostapd_cli"

// Hostapd is the real system.HostapdManager for the read-only part of Step 4. It overrides
// only ConnectedStations; everything else — the whole wpa_psk_file write path — delegates to
// the embedded fallback (the mock) until Step 7, whose blast radius demands a lab SSID first.
type Hostapd struct {
	system.HostapdManager // write path, delegated until Step 7

	run        runner.Runner
	controlDir string // hostapd control socket directory, system.paths.hostapd_control
}

func NewHostapd(fallback system.HostapdManager, run runner.Runner, controlDir string) *Hostapd {
	return &Hostapd{HostapdManager: fallback, run: run, controlDir: controlDir}
}

var _ system.HostapdManager = (*Hostapd)(nil)

// ConnectedStations reads the association table via `hostapd_cli all_sta`. A runner failure is
// returned, never papered over with the mock's synthetic station: the preflight already names
// the missing control socket directory, and a fake association on a security dashboard is
// worse than an error.
func (h *Hostapd) ConnectedStations(ctx context.Context) ([]system.Station, error) {
	res, err := h.run.Run(ctx, runner.Command{
		Path: hostapdCliPath,
		Args: []string{"-p", h.controlDir, "all_sta"},
	})
	if err != nil {
		return nil, fmt.Errorf("hostapd_cli all_sta: %w", err)
	}
	return ParseAllSta(res.Stdout, time.Now().UTC()), nil
}
