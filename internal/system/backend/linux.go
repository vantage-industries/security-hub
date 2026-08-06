//go:build linux

package backend

import (
	"log/slog"

	"security-hub/internal/system"
	"security-hub/internal/system/linux"
	"security-hub/internal/system/runner"
)

var Binaries = []string{
	"/usr/sbin/hostapd_cli", // station table, PSK reload
	"/usr/sbin/ipset",       // timed internet windows
	"/usr/sbin/iptables",    // present today; superseded by nft
	"/usr/sbin/nft",         // absent today — see SYSTEM-INTEGRATION.md §3
	"/usr/bin/dnsmasq",      // --test only; the daemon itself is signalled, not executed
	"/usr/bin/suricata",     // --build-info only; the daemon is read through its log
	"/usr/bin/systemctl",    // service status
}

func newLinux(opts Options) (system.Set, error) {
	run, err := runner.New(Binaries)
	if err != nil {
		return system.Set{}, err
	}
	if missing := run.Missing(); len(missing) > 0 {
		slog.Warn("linux backend: allow-listed binaries absent from this host; "+
			"the capabilities depending on them will fail when implemented",
			"missing", missing)
	}
	slog.Info("linux backend selected", "binaries_available", len(run.Allowed())-len(run.Missing()))

	set := MockSet(opts)
	set.Preflight = linux.NewPreflightReporter(run, linux.Paths{
		DnsmasqLeases:  opts.Paths.DnsmasqLeases,
		SuricataEve:    opts.Paths.SuricataEve,
		HostapdControl: opts.Paths.HostapdControl,
	})
	set.Control = linux.NewController(run, opts.Hostname, opts.DBPath, opts.Version)
	// TODO(system): Step 4 — Hostapd.ConnectedStations, DHCP.ActiveLeases, Suricata.Status and
	//               RecentEvents, Ipset.ActiveWindows, OUI ingest. All read-only.
	// TODO(system): Step 6 — Ipset writes. Step 7 — DHCP reservations, then hostapd PSK writes.
	// TODO(system): Step 8 — FirewallRenderer.Apply/Rollback, gated on nft reaching the image.
	return set, nil
}
