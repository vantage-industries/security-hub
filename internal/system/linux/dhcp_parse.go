// Pure parsing and resolution for the dnsmasq lease table. Untagged for the same reason as
// parse.go: nothing here opens a file — the tagged side (dhcp.go) reads, this side parses, and
// the tests run on the macOS development host.
package linux

import (
	"net/netip"
	"strconv"
	"strings"
	"time"

	"security-hub/internal/models"
	"security-hub/internal/system"
)

// ParseDnsmasqLeases parses the text of dnsmasq's lease file into system.Lease values.
//
// Each IPv4 lease is one line: `<expiry-unix> <mac> <ip> <hostname> <client-id>`, with `*`
// standing in for an unknown hostname or client-id. The file may also carry a `duid` header
// line and IPv6 lease lines (an IAID where the MAC would be, a colon-riddled address) — both
// are skipped, since the appliance is v4-only today. Expired leases (expiry <= now) and
// malformed lines are skipped too; a corrupt line costs one entry, never the whole table.
//
// Starts stays zero because the file does not record it — dnsmasq persists only the expiry.
// VLANID is likewise left 0 here; ResolveLeaseVLANs stamps it from the database's subnets.
func ParseDnsmasqLeases(text string, now time.Time) []system.Lease {
	leases := []system.Lease{}
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue // blank, truncated or the short `duid` header
		}
		if fields[0] == "duid" {
			continue // server DUID record, not a lease
		}

		expiry, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil {
			continue
		}
		ends := time.Unix(expiry, 0).UTC()
		if !ends.After(now) {
			continue // expired: dnsmasq keeps the line until its next rewrite
		}

		mac, err := models.NormalizeMAC(fields[1])
		if err != nil {
			continue // an IPv6 lease carries an IAID here, so this also drops those
		}
		ip := fields[2]
		if strings.Contains(ip, ":") {
			continue // IPv6 address — v4-only appliance today
		}

		hostname := fields[3]
		if hostname == "*" {
			hostname = ""
		}

		leases = append(leases, system.Lease{
			MAC:       mac,
			IPAddress: ip,
			Hostname:  hostname,
			Ends:      ends,
		})
	}
	return leases
}

// ResolveLeaseVLANs stamps each lease's VLANID by matching its address against the deployed
// VLANs' subnets. An address inside no deployed subnet keeps VLANID 0 — a visible "unknown
// segment", never an invented one; the caller decides what to make of it.
func ResolveLeaseVLANs(leases []system.Lease, vlans []models.VLAN) []system.Lease {
	type subnet struct {
		prefix netip.Prefix
		vid    uint
	}
	subnets := make([]subnet, 0, len(vlans))
	for _, v := range vlans {
		if !v.IsDeployed {
			continue
		}
		prefix, err := netip.ParsePrefix(v.SubnetCIDR)
		if err != nil {
			continue // one malformed subnet must not sink the whole lease table
		}
		subnets = append(subnets, subnet{prefix: prefix.Masked(), vid: v.VID})
	}

	for i := range leases {
		addr, err := netip.ParseAddr(leases[i].IPAddress)
		if err != nil {
			continue
		}
		for _, s := range subnets {
			if s.prefix.Contains(addr) {
				leases[i].VLANID = s.vid
				break
			}
		}
	}
	return leases
}
