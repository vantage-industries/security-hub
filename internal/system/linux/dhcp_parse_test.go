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
	leases := ParseDnsmasqLeases(dnsmasqLeasesFixture, leaseNow, leaseNow)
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
	if leases := ParseDnsmasqLeases("", leaseNow, leaseNow); len(leases) != 0 {
		t.Fatalf("empty file should yield no leases, got %+v", leases)
	}
}

func TestParseDnsmasqLeasesExpiryBoundary(t *testing.T) {
	// A lease expiring exactly now is expired: expiry <= now is skipped.
	line := "1754400000 aa:bb:cc:dd:ee:ff 192.168.10.42 host *\n"
	if leases := ParseDnsmasqLeases(line, leaseNow, leaseNow); len(leases) != 0 {
		t.Fatalf("lease expiring exactly at now should be skipped, got %+v", leases)
	}
}

// The recorded defect, from the deployed hub: dnsmasq 2.91 there reports "no-RTC" in its compile
// options, so it writes the lease length (43200 = 12h) where an absolute expiry was assumed. Read
// as an epoch that is 1970-01-01T12:00Z, so every lease in the file parsed as expired, the
// observer recorded nothing, and each device kept showing the address its classification had
// allocated (192.168.50.10) instead of the one dnsmasq handed out (192.168.50.99).
func TestParseDnsmasqLeasesBrokenRTCLengths(t *testing.T) {
	const brokenRTC = `43200 58:04:4f:b0:bc:1e 192.168.5.29 P100 *
43200 98:2c:bc:9f:00:a1 192.168.50.42 LAPTOP-2FVF5TCG 01:98:2c:bc:9f:00:a1
43200 fa:7e:4f:08:44:92 192.168.50.99 Urzadzenie-A56 01:fa:7e:4f:08:44:92
`
	writtenAt := leaseNow.Add(-1 * time.Hour)
	leases := ParseDnsmasqLeases(brokenRTC, leaseNow, writtenAt)
	if len(leases) != 3 {
		t.Fatalf("got %d leases, want 3 — a lease length must not be read as an epoch: %+v",
			len(leases), leases)
	}
	if leases[2].IPAddress != "192.168.50.99" || leases[2].MAC != "fa7e4f084492" {
		t.Errorf("third lease = %s/%s, want 192.168.50.99/fa7e4f084492",
			leases[2].MAC, leases[2].IPAddress)
	}
	// The length counts from the file's last write, not from the read: dnsmasq never persists the
	// remaining time, so the write is the only anchor there is.
	if want := writtenAt.Add(12 * time.Hour); !leases[0].Ends.Equal(want) {
		t.Errorf("Ends = %v, want %v (mtime + length)", leases[0].Ends, want)
	}
}

// A length whose window has run out is still expired — the broken-RTC path must not turn the
// expiry check off, only re-base it.
func TestParseDnsmasqLeasesBrokenRTCStaleFile(t *testing.T) {
	line := "3600 aa:bb:cc:dd:ee:ff 192.168.10.42 host *\n"
	stale := leaseNow.Add(-2 * time.Hour)
	if leases := ParseDnsmasqLeases(line, leaseNow, stale); len(leases) != 0 {
		t.Fatalf("a length that elapsed before now should be skipped, got %+v", leases)
	}
}

// dnsmasq writes 0 for a lease that never expires, in both clock modes.
func TestParseDnsmasqLeasesInfinite(t *testing.T) {
	line := "0 aa:bb:cc:dd:ee:ff 192.168.10.42 host *\n"
	leases := ParseDnsmasqLeases(line, leaseNow, leaseNow)
	if len(leases) != 1 {
		t.Fatalf("an infinite lease should be live, got %+v", leases)
	}
	if !leases[0].Ends.IsZero() {
		t.Errorf("Ends = %v, want zero for an infinite lease", leases[0].Ends)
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
		{MAC: "665544332211", IPAddress: "192.168.99.5"}, // in a subnet, but not a deployed one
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
