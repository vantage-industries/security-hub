package linux

import (
	"fmt"
	"path/filepath"
	"sort"

	"security-hub/internal/system"
)

type Paths struct {
	DnsmasqLeases       string // dnsmasq lease file, parsed by DHCPManager.ActiveLeases
	SuricataEve         string // eve.json, tailed by SuricataReader.RecentEvents
	HostapdControl      string // hostapd control socket directory, used by hostapd_cli
	DnsmasqReservations string
	DnsmasqLog          string // dnsmasq log-queries/log-dhcp output, read by ResolverLogReader
}

var optionalBinaries = map[string]string{
	"/usr/sbin/nft":      "absent on the current image; Step 8 (nft apply) is gated on the nftables package",
	"/usr/sbin/iptables": "legacy placeholder only; retired by Step 8",
}

func BuildPreflightChecks(
	allowed, missingBinaries []string,
	modules map[string]bool,
	capMask uint64, capErr error,
	paths Paths, pathExists map[string]bool,
) []system.PreflightCheck {
	missing := make(map[string]bool, len(missingBinaries))
	for _, b := range missingBinaries {
		missing[b] = true
	}

	var checks []system.PreflightCheck

	for _, bin := range allowed {
		detail, optional := optionalBinaries[bin]
		c := system.PreflightCheck{Name: bin, Kind: "binary", OK: !missing[bin], Optional: optional}
		if !c.OK {
			c.Detail = "absent"
			if optional {
				c.Detail = detail
			}
		}
		checks = append(checks, c)
	}

	checks = append(checks, system.PreflightCheck{
		Name: "module:nf_tables", Kind: "module", OK: modules["nf_tables"], Optional: true,
		Detail: "kernel side of Step 8; loadable module, present on the probed image",
	})
	if modules["x_tables"] {
		checks = append(checks, system.PreflightCheck{
			Name: "module:x_tables", Kind: "module", OK: true, Optional: true,
			Detail: "legacy placeholder ruleset still active; Step 8 retires it",
		})
	}

	if capErr != nil {
		checks = append(checks, system.PreflightCheck{
			Name: "cap:probe", Kind: "capability", OK: false, Optional: true,
			Detail: fmt.Sprintf("could not read effective capabilities: %v", capErr),
		})
	} else {
		capDetail := map[uint]string{
			CapNetAdmin: "required for firewall and ipset writes (Steps 6+)",
			CapNetRaw:   "raw sockets, only if a future probe needs one",
			CapSysBoot:  "required for POST /system/reboot and factory reset",
			CapKill: "not granted, and this image ships no polkit: the DHCP reservation file " +
				"is written but dnsmasq is never signalled to re-read it, so a static IP takes " +
				"effect only after dnsmasq restarts",
		}
		bits := make([]uint, 0, len(CapabilityNames))
		for bit := range CapabilityNames {
			bits = append(bits, bit)
		}
		sort.Slice(bits, func(i, j int) bool { return bits[i] < bits[j] })
		for _, bit := range bits {
			c := system.PreflightCheck{
				Name: "cap:" + CapabilityNames[bit], Kind: "capability",
				OK: HasCapability(capMask, bit), Optional: true,
			}
			if !c.OK {
				c.Detail = capDetail[bit]
			}
			checks = append(checks, c)
		}
	}

	for _, p := range []struct {
		path, gates string
		optional    bool
	}{
		{path: paths.DnsmasqLeases, gates: "DHCPManager.ActiveLeases reads this lease file"},
		{path: paths.SuricataEve, gates: "SuricataReader.RecentEvents tails this log"},
		{path: paths.HostapdControl, gates: "hostapd_cli talks to this control socket directory"},
		{path: reservationDir(paths.DnsmasqReservations), gates: "the DHCP reservation file is written into this directory"},
		{path: paths.DnsmasqLog, optional: true,
			gates: "ResolverLogReader reads it for DNS and DHCP fingerprints; needs log-queries, " +
				"log-dhcp and log-facility in the dnsmasq config"},
	} {
		if p.path == "" {
			continue
		}
		c := system.PreflightCheck{
			Name: "path:" + p.path, Kind: "path", OK: pathExists[p.path], Optional: p.optional,
		}
		if !c.OK {
			c.Detail = "not found — " + p.gates + "; fix system.paths in config if the image uses another location"
		}
		checks = append(checks, c)
	}

	return checks
}

func reservationDir(path string) string {
	if path == "" {
		return ""
	}
	return filepath.Dir(path)
}
