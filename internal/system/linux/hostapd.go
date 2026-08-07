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

// Hostapd is the real system.HostapdManager: it reads the association table (Step 4) and
// renders the wpa_psk_file that decides which segment each credential steers into (Step 7).
//
// This is the highest-blast-radius writer in the system. The file it renders is the sole
// authority on who may join the network at all, so it is written atomically, only when the
// contents actually change, and never from inside a caller's transaction.
type Hostapd struct {
	run         runner.Runner
	controlDir  string // hostapd control socket directory, system.paths.hostapd_control
	iface       string // BSS to talk to, system.hostapd_interface
	pskFilePath string // wpa_psk_file, system.paths.hostapd_psk_file

	// pending holds passphrases minted by GeneratePSK but not yet written to the file. The
	// database never stores a passphrase, and the file is written by the reconciler after
	// commit, so this is where a freshly minted secret lives in between.
	mu      sync.Mutex
	pending map[string]string
	// warnedMissing remembers which assignments have already been reported as having no
	// passphrase, so a durable condition is stated once rather than on every pass.
	warnedMissing map[string]struct{}
}

func NewHostapd(run runner.Runner, controlDir, iface, pskFilePath string) *Hostapd {
	return &Hostapd{
		run: run, controlDir: controlDir, iface: iface, pskFilePath: pskFilePath,
		pending:       make(map[string]string),
		warnedMissing: make(map[string]struct{}),
	}
}

var _ system.HostapdManager = (*Hostapd)(nil)

// cliArgs builds a hostapd_cli invocation against the configured control directory, naming the
// BSS explicitly whenever one is configured. hostapd puts one socket per interface there, so an
// appliance running the approved guest SSID on a second radio offers two; without -i,
// hostapd_cli queries whichever it finds first, which would mean reading guest associations as
// the identified-device table and reloading the wrong BSS's credentials.
func (h *Hostapd) cliArgs(command string) []string {
	args := []string{"-p", h.controlDir}
	if h.iface != "" {
		args = append(args, "-i", h.iface)
	}
	return append(args, command)
}

// ConnectedStations reads the association table via `hostapd_cli all_sta`. A runner failure is
// returned, never papered over with synthetic data: a fake association on a security dashboard
// is worse than an error.
func (h *Hostapd) ConnectedStations(ctx context.Context) ([]system.Station, error) {
	res, err := h.run.Run(ctx, runner.Command{Path: hostapdCliPath, Args: h.cliArgs("all_sta")})
	if err != nil {
		return nil, fmt.Errorf("hostapd_cli all_sta: %w", err)
	}
	return ParseAllSta(res.Stdout, time.Now().UTC()), nil
}
