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
	iface      string // BSS to query, system.hostapd_interface
}

func NewHostapd(fallback system.HostapdManager, run runner.Runner, controlDir, iface string) *Hostapd {
	return &Hostapd{HostapdManager: fallback, run: run, controlDir: controlDir, iface: iface}
}

var _ system.HostapdManager = (*Hostapd)(nil)

// ConnectedStations reads the association table via `hostapd_cli all_sta`. A runner failure is
// returned, never papered over with the mock's synthetic station: the preflight already names
// the missing control socket directory, and a fake association on a security dashboard is
// worse than an error.
//
// The BSS is named explicitly whenever iface is configured. hostapd puts one socket per
// interface in the control directory, so an appliance running a second radio — the approved
// guest SSID — offers hostapd_cli two of them, and without -i it queries whichever it happens
// to find first. Reporting guest associations as the PSK-anchored device table would be wrong
// in the direction that matters: it attributes an anonymous visitor's session to an identified
// device.
func (h *Hostapd) ConnectedStations(ctx context.Context) ([]system.Station, error) {
	args := []string{"-p", h.controlDir}
	if h.iface != "" {
		args = append(args, "-i", h.iface)
	}
	args = append(args, "all_sta")

	res, err := h.run.Run(ctx, runner.Command{Path: hostapdCliPath, Args: args})
	if err != nil {
		return nil, fmt.Errorf("hostapd_cli all_sta: %w", err)
	}
	return ParseAllSta(res.Stdout, time.Now().UTC()), nil
}
