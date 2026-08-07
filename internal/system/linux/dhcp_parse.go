package linux

import (
	"net/netip"
	"strconv"
	"strings"
	"time"

	"security-hub/internal/models"
	"security-hub/internal/system"
)

func ParseDnsmasqLeases(text string, now time.Time) []system.Lease {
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
		ends := time.Unix(expiry, 0).UTC()
		if !ends.After(now) {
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
