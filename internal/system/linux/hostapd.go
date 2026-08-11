//go:build linux

package linux

import (
	"context"
	"fmt"
	"sync"
	"time"

	"security-hub/internal/system"
	"security-hub/internal/system/runner"
)

const hostapdCliPath = "/usr/sbin/hostapd_cli"

type Hostapd struct {
	run         runner.Runner
	controlDir  string // hostapd control socket directory, system.paths.hostapd_control
	iface       string // BSS to talk to, system.hostapd_interface
	pskFilePath string // wpa_psk_file, system.paths.hostapd_psk_file

	mu        sync.Mutex
	pending   map[string]string
	warnedPSK map[string]struct{}
}

func NewHostapd(run runner.Runner, controlDir, iface, pskFilePath string) *Hostapd {
	return &Hostapd{
		run: run, controlDir: controlDir, iface: iface, pskFilePath: pskFilePath,
		pending:   make(map[string]string),
		warnedPSK: make(map[string]struct{}),
	}
}

var _ system.HostapdManager = (*Hostapd)(nil)

func (h *Hostapd) cliArgs(command string, rest ...string) []string {
	args := []string{"-p", h.controlDir}
	if h.iface != "" {
		args = append(args, "-i", h.iface)
	}
	return append(append(args, command), rest...)
}

func (h *Hostapd) RadioSettings(ctx context.Context) (system.RadioSettings, error) {
	files, err := readConfigs(hostapdConfigGlobs)
	if len(files) == 0 {
		r := system.RadioSettings{Interface: h.iface, Unreadable: "no hostapd config was readable"}
		if err != nil {
			r.Unreadable = err.Error()
		}
		return r, nil
	}

	path, text := SelectHostapdConfig(files, h.iface)
	if path == "" {
		return system.RadioSettings{
			Interface: h.iface,
			Unreadable: fmt.Sprintf("none of the %d readable hostapd configs declares interface=%s",
				len(files), h.iface),
		}, nil
	}

	settings := ParseRadioSettings(text)
	settings.ConfigPath, settings.Readable = path, true
	if settings.Interface == "" {
		settings.Interface = h.iface
	}
	return settings, nil
}

func (h *Hostapd) ConnectedStations(ctx context.Context) ([]system.Station, error) {
	res, err := h.run.Run(ctx, runner.Command{Path: hostapdCliPath, Args: h.cliArgs("all_sta")})
	if err != nil {
		return nil, fmt.Errorf("hostapd_cli all_sta: %w", err)
	}
	return ParseAllSta(res.Stdout, time.Now().UTC()), nil
}
