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

const (
	hostapdCliPath   = "/usr/sbin/hostapd_cli"
	noGuestInterface = "system.hostapd_guest_interface is not configured"
)

type Hostapd struct {
	run         runner.Runner
	controlDir  string // hostapd control socket directory, system.paths.hostapd_control
	iface       string // BSS to talk to, system.hostapd_interface
	guestIface  string // guest BSS, system.hostapd_guest_interface; read-only
	pskFilePath string // wpa_psk_file, system.paths.hostapd_psk_file

	mu        sync.Mutex
	pending   map[string]string
	warnedPSK map[string]struct{}
}

func NewHostapd(run runner.Runner, controlDir, iface, guestIface, pskFilePath string) *Hostapd {
	return &Hostapd{
		run: run, controlDir: controlDir, iface: iface, guestIface: guestIface,
		pskFilePath: pskFilePath,
		pending:     make(map[string]string),
		warnedPSK:   make(map[string]struct{}),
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
	return h.radioFor(h.iface, false), nil
}

func (h *Hostapd) GuestRadioSettings(ctx context.Context) (system.RadioSettings, error) {
	if h.guestIface == "" {
		return system.RadioSettings{Unreadable: noGuestInterface}, nil
	}
	return h.radioFor(h.guestIface, true), nil
}

func (h *Hostapd) GuestCredential(ctx context.Context) (system.GuestCredential, error) {
	if h.guestIface == "" {
		return system.GuestCredential{Unreadable: noGuestInterface}, nil
	}

	cred := system.GuestCredential{Interface: h.guestIface}
	path, text, why := h.configFor(h.guestIface, true)
	if path == "" {
		cred.Unreadable = why
		return cred, nil
	}

	cred.ConfigPath, cred.SSID = path, DeclaredSetting(text, "ssid", '=')
	cred.Passphrase, cred.Unreadable = ParsePassphrase(text)
	cred.Readable = cred.Passphrase != ""
	return cred, nil
}

func (h *Hostapd) radioFor(iface string, strict bool) system.RadioSettings {
	path, text, why := h.configFor(iface, strict)
	if path == "" {
		return system.RadioSettings{Interface: iface, Unreadable: why}
	}

	settings := ParseRadioSettings(text)
	settings.ConfigPath, settings.Readable = path, true
	if settings.Interface == "" {
		settings.Interface = iface
	}
	return settings
}

func (h *Hostapd) configFor(iface string, strict bool) (path, text, unreadable string) {
	files, err := readConfigs(hostapdConfigGlobs)
	if len(files) == 0 {
		if err != nil {
			return "", "", err.Error()
		}
		return "", "", "no hostapd config was readable"
	}

	if strict {
		path, text = SelectHostapdConfigStrict(files, iface)
	} else {
		path, text = SelectHostapdConfig(files, iface)
	}
	if path == "" {
		return "", "", fmt.Sprintf(
			"none of the %d readable hostapd configs declares interface=%s", len(files), iface)
	}
	return path, text, ""
}

func (h *Hostapd) ConnectedStations(ctx context.Context) ([]system.Station, error) {
	res, err := h.run.Run(ctx, runner.Command{Path: hostapdCliPath, Args: h.cliArgs("all_sta")})
	if err != nil {
		return nil, fmt.Errorf("hostapd_cli all_sta: %w", err)
	}
	return ParseAllSta(res.Stdout, time.Now().UTC()), nil
}
