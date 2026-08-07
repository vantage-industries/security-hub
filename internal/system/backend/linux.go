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

		DnsmasqReservations: opts.Paths.DnsmasqReservations,
	})
	set.Control = linux.NewController(run, opts.Hostname, opts.DBPath, opts.Version)

	// The Step 4 read path. Each wraps the mock as fallback for its still-mocked write
	// methods, so the seam swaps one method at a time as later steps land the writers.
	set.Hostapd = linux.NewHostapd(run, opts.Paths.HostapdControl, opts.HostapdInterface, opts.Paths.HostapdPSKFile)
	set.DHCP = linux.NewDHCP(opts.DB, run, opts.Paths.DnsmasqLeases, opts.Paths.DnsmasqReservations)
	set.Suricata = linux.NewSuricata(run, opts.Paths.SuricataEve)
	set.Windows = linux.NewNftWindows(run, opts.DB, opts.NftFamily, opts.NftTable)

	set.Firewall = linux.NewFirewall(set.Firewall, run, linux.FirewallOptions{
		GenerationDir: opts.FirewallGenerationDir,
		ConfirmWindow: opts.FirewallConfirmWindow,
		Family:        opts.NftFamily,
		Table:         opts.NftTable,
		RetireFamily:  opts.RetireNftFamily,
		RetireTable:   opts.RetireNftTable,
	})

	return set, nil
}
