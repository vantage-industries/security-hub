package linux

import (
	"net/netip"
	"strconv"
	"strings"
	"time"

	"security-hub/internal/models"
	"security-hub/internal/system"
)

// A dnsmasq built with HAVE_BROKEN_RTC — "no-RTC" in its compile options, which is what this
// image ships — writes the lease *length* in the first column instead of an absolute expiry,
// because a host that boots without a clock has no epoch worth persisting. Read as a timestamp,
// every such lease lands in 1970 and the whole file parses as expired.
const leaseEpochCutoff = 1_000_000_000 // 2001-09-09; no lease length comes near it

// ParseDnsmasqLeases reads the lease file. writtenAt is the file's modification time: under a
// broken-RTC dnsmasq it is the only base a duration can be counted from, since the remaining time
// is never persisted — only the length dnsmasq re-bases onto its own clock at startup.
func ParseDnsmasqLeases(text string, now, writtenAt time.Time) []system.Lease {
	leases := []system.Lease{}
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		if fields[0] == "duid" {
			continue
		}

		expiry, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil {
			continue
		}
		ends := leaseEnds(expiry, now, writtenAt)
		if !ends.IsZero() && !ends.After(now) {
			continue
		}

		mac, err := models.NormalizeMAC(fields[1])
		if err != nil {
			continue
		}
		ip := fields[2]
		if strings.Contains(ip, ":") {
			continue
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

func leaseEnds(expiry int64, now, writtenAt time.Time) time.Time {
	switch {
	case expiry <= 0:
		return time.Time{}
	case expiry < leaseEpochCutoff:
		base := writtenAt
		if base.IsZero() {
			base = now
		}
		return base.Add(time.Duration(expiry) * time.Second).UTC()
	default:
		return time.Unix(expiry, 0).UTC()
	}
}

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
			continue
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
