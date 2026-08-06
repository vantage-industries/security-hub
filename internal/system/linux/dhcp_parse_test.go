package linux

import (
	"testing"
	"time"

	"security-hub/internal/models"
	"security-hub/internal/system"
)

// leaseNow anchors the fixture: entries above it are active, at or below it expired.
var leaseNow = time.Unix(1_754_400_000, 0).UTC() // 2025-08-05T13:20:00Z

// dnsmasqLeasesFixture mixes everything the parser must survive: two active v4 leases (one
// with `*` for the hostname), one expired, the `duid` header, an IPv6 lease line, and two
// malformed lines (non-numeric expiry, too few fields).
const dnsmasqLeasesFixture = `duid 00:01:00:01:2b:3c:4d:5e:aa:bb:cc:dd:ee:ff
1754450000 aa:bb:cc:dd:ee:ff 192.168.10.42 living-room-laptop 01:aa:bb:cc:dd:ee:ff
1754450000 5C:E9:31:12:34:56 192.168.40.7 * *
1754300000 00:11:22:33:44:55 192.168.10.99 stale-phone *
1754450000 00000001 fd00::1a2b:3c4d:5e6f:7a8b some-host6 00:01:00:01:2b:3c:4d:5e
not-a-timestamp aa:aa:aa:aa:aa:aa 192.168.10.5 broken *
1754450000 aa:bb
`

func TestParseDnsmasqLeases(t *testing.T) {
	leases := ParseDnsmasqLeases(dnsmasqLeasesFixture, leaseNow)
	if len(leases) != 2 {
		t.Fatalf("got %d leases, want 2: %+v", len(leases), leases)
	}

	first := leases[0]
	if first.MAC != "aabbccddeeff" {
		t.Errorf("MAC = %q, want normalised aabbccddeeff", first.MAC)
	}
	if first.IPAddress != "192.168.10.42" {
		t.Errorf("IPAddress = %q, want 192.168.10.42", first.IPAddress)
	}
	if first.Hostname != "living-room-laptop" {
		t.Errorf("Hostname = %q, want living-room-laptop", first.Hostname)
	}
	if want := time.Unix(1_754_450_000, 0).UTC(); !first.Ends.Equal(want) {
		t.Errorf("Ends = %v, want %v", first.Ends, want)
	}
	if !first.Starts.IsZero() {
		t.Errorf("Starts = %v, want zero — the lease file does not record it", first.Starts)
	}
	if first.VLANID != 0 {
		t.Errorf("VLANID = %d, want 0 before resolution", first.VLANID)
	}

	second := leases[1]
	if second.MAC != "5ce931123456" {
		t.Errorf("MAC = %q, want lowercased 5ce931123456", second.MAC)
	}
	if second.Hostname != "" {
		t.Errorf("Hostname = %q, want empty for `*`", second.Hostname)
	}
}

func TestParseDnsmasqLeasesEmpty(t *testing.T) {
	if leases := ParseDnsmasqLeases("", leaseNow); len(leases) != 0 {
		t.Fatalf("empty file should yield no leases, got %+v", leases)
	}
}

func TestParseDnsmasqLeasesExpiryBoundary(t *testing.T) {
	// A lease expiring exactly now is expired: expiry <= now is skipped.
	line := "1754400000 aa:bb:cc:dd:ee:ff 192.168.10.42 host *\n"
	if leases := ParseDnsmasqLeases(line, leaseNow); len(leases) != 0 {
		t.Fatalf("lease expiring exactly at now should be skipped, got %+v", leases)
	}
}

func TestResolveLeaseVLANs(t *testing.T) {
	vlans := []models.VLAN{
		{VID: 10, SubnetCIDR: "192.168.10.0/24", IsDeployed: true},
		{VID: 40, SubnetCIDR: "192.168.40.0/24", IsDeployed: true},
		{VID: 99, SubnetCIDR: "192.168.99.0/24", IsDeployed: false}, // reserved, never matched
	}
	leases := []system.Lease{
		{MAC: "aabbccddeeff", IPAddress: "192.168.10.42"},
		{MAC: "5ce931123456", IPAddress: "192.168.40.7"},
		{MAC: "001122334455", IPAddress: "192.168.1.50"}, // outside every deployed subnet
		{MAC: "665544332211", IPAddress: "192.168.99.5"},    // in a subnet, but not a deployed one
	}

	resolved := ResolveLeaseVLANs(leases, vlans)
	if len(resolved) != 4 {
		t.Fatalf("got %d leases, want 4", len(resolved))
	}
	for i, want := range []uint{10, 40, 0, 0} {
		if resolved[i].VLANID != want {
			t.Errorf("lease %d (%s): VLANID = %d, want %d",
				i, resolved[i].IPAddress, resolved[i].VLANID, want)
		}
	}
}

func TestResolveLeaseVLANsMalformedSubnet(t *testing.T) {
	vlans := []models.VLAN{
		{VID: 5, SubnetCIDR: "not-a-cidr", IsDeployed: true},
		{VID: 10, SubnetCIDR: "192.168.10.0/24", IsDeployed: true},
	}
	leases := []system.Lease{{MAC: "aabbccddeeff", IPAddress: "192.168.10.42"}}

	resolved := ResolveLeaseVLANs(leases, vlans)
	if resolved[0].VLANID != 10 {
		t.Fatalf("VLANID = %d, want 10 — a malformed subnet must not sink the rest", resolved[0].VLANID)
	}
}
