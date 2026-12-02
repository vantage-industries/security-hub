package linux_test

import (
	"testing"
	"time"

	"security-hub/internal/models"
	"security-hub/internal/system/linux"
)

// A capture of what dnsmasq writes with log-queries and log-dhcp enabled, including the lines we
// do not want: forwards, replies, range announcements and a lease for a different client.
const dnsmasqLog = `Aug 10 20:14:58 hub dnsmasq-dhcp[1234]: 3f2a1b0c available DHCP range: 192.168.5.10 -- 192.168.5.99
Aug 10 20:14:58 hub dnsmasq-dhcp[1234]: 3f2a1b0c vendor class: TP-LINK
Aug 10 20:14:58 hub dnsmasq-dhcp[1234]: 3f2a1b0c DHCPDISCOVER(br-vlan5) aa:bb:cc:dd:ee:01
Aug 10 20:14:58 hub dnsmasq-dhcp[1234]: 3f2a1b0c DHCPOFFER(br-vlan5) 192.168.5.42 aa:bb:cc:dd:ee:01
Aug 10 20:14:58 hub dnsmasq-dhcp[1234]: 3f2a1b0c requested options: 1:netmask, 3:router, 6:dns-server, 15:domain-name
Aug 10 20:15:03 hub dnsmasq[1234]: query[A] devs.tplinkcloud.com from 192.168.5.42
Aug 10 20:15:03 hub dnsmasq[1234]: forwarded devs.tplinkcloud.com to 1.1.1.1
Aug 10 20:15:03 hub dnsmasq[1234]: reply devs.tplinkcloud.com is 3.4.5.6
Aug 10 20:15:04 hub dnsmasq[1234]: query[AAAA] N-Devs.TPLinkCloud.com. from 192.168.5.42
Aug 10 20:15:09 hub dnsmasq[1234]: query[A] pool.ntp.org from 192.168.5.43
`

func TestParseResolverLogExtractsQueries(t *testing.T) {
	now := time.Date(2026, 8, 10, 21, 0, 0, 0, time.UTC)
	obs := linux.ParseResolverLog([]byte(dnsmasqLog), now)

	if len(obs.Queries) != 3 {
		t.Fatalf("got %d queries, want 3 (forwarded and reply lines are not queries): %+v",
			len(obs.Queries), obs.Queries)
	}
	if got := obs.Queries[0]; got.Domain != "devs.tplinkcloud.com" || got.ClientIP != "192.168.5.42" {
		t.Errorf("first query = %+v", got)
	}
	// Case and the trailing root dot are normalised, or the same name lands as several rows.
	if got := obs.Queries[1].Domain; got != "n-devs.tplinkcloud.com" {
		t.Errorf("domain = %q, want it lowercased with the root dot stripped", got)
	}
	if got := obs.Queries[0].At; !got.Equal(time.Date(2026, 8, 10, 20, 15, 3, 0, time.UTC)) {
		t.Errorf("timestamp = %s, want the log's own time anchored to the current year", got)
	}
}

func TestParseResolverLogConvertsLocalTimezoneToUTC(t *testing.T) {
	// dnsmasq syslog timestamps carry no timezone offset and are written in the host's
	// local timezone (e.g. CEST / UTC+2).
	cest := time.FixedZone("CEST", 2*60*60)
	now := time.Date(2026, 10, 6, 1, 0, 0, 0, cest)
	log := "Oct  6 00:58:24 hub dnsmasq[1234]: query[A] example.com from 192.168.1.50\n"

	obs := linux.ParseResolverLog([]byte(log), now)
	if len(obs.Queries) != 1 {
		t.Fatalf("got %d queries, want 1", len(obs.Queries))
	}
	wantUTC := time.Date(2026, 10, 5, 22, 58, 24, 0, time.UTC)
	if !obs.Queries[0].At.Equal(wantUTC) {
		t.Errorf("timestamp = %s, want %s (converted from CEST to UTC)", obs.Queries[0].At, wantUTC)
	}
}

// TestParseResolverLogCorrelatesOptionsToAMAC is the awkward part of this format: the option
// lines name no client at all, only a transaction id shared with the DHCP message that does.
func TestParseResolverLogCorrelatesOptionsToAMAC(t *testing.T) {
	now := time.Date(2026, 8, 10, 21, 0, 0, 0, time.UTC)
	obs := linux.ParseResolverLog([]byte(dnsmasqLog), now)

	if len(obs.Fingerprints) != 2 {
		t.Fatalf("got %d fingerprints, want vendor class and parameter list: %+v",
			len(obs.Fingerprints), obs.Fingerprints)
	}
	bySource := map[string]string{}
	for _, f := range obs.Fingerprints {
		if f.MAC != "aabbccddee01" {
			t.Errorf("fingerprint %+v is attributed to %q, want the transaction's MAC", f, f.MAC)
		}
		bySource[f.Source] = f.Value
	}
	if got := bySource[models.FingerprintDHCPVendorClass]; got != "TP-LINK" {
		t.Errorf("vendor class = %q", got)
	}
	// Numbers only: dnsmasq's names for the options differ between builds, so keeping them would
	// make the same client fingerprint differently on two appliances.
	if got := bySource[models.FingerprintDHCPParamList]; got != "1,3,6,15" {
		t.Errorf("parameter list = %q, want the option numbers alone", got)
	}
}

// TestParseResolverLogIgnoresTheAddressBesideTheMAC pins a false positive that the MAC
// normaliser makes easy: it strips dots as separators, so a dotted-quad of the right length
func TestParseResolverLogJoinsASplitOptionList(t *testing.T) {
	log := `Sep 14 23:20:16 hub dnsmasq-dhcp[1]: 77 DHCPREQUEST(br-vlan10) 0e:95:59:aa:bb:cc
Sep 14 23:20:16 hub dnsmasq-dhcp[1]: 77 vendor class: android-dhcp-16
Sep 14 23:20:16 hub dnsmasq-dhcp[1]: 77 requested options: 1:netmask, 3:router, 6:dns-server, 15:domain-name, 
Sep 14 23:20:16 hub dnsmasq-dhcp[1]: 77 requested options: 26:mtu, 28:broadcast, 51:lease-time, 58:T1, 
Sep 14 23:20:16 hub dnsmasq-dhcp[1]: 77 requested options: 59:T2, 43:vendor-encap, 114:, 108:
Sep 14 23:20:16 hub dnsmasq-dhcp[1]: 77 DHCPACK(br-vlan10) 192.168.10.23 0e:95:59:aa:bb:cc
Sep 14 23:20:16 hub dnsmasq-dhcp[1]: 77 requested options: 1:netmask, 3:router, 6:dns-server, 15:domain-name, 
Sep 14 23:20:16 hub dnsmasq-dhcp[1]: 77 requested options: 26:mtu, 28:broadcast, 51:lease-time, 58:T1, 
Sep 14 23:20:16 hub dnsmasq-dhcp[1]: 77 requested options: 59:T2, 43:vendor-encap, 114:, 108:
`
	obs := linux.ParseResolverLog([]byte(log), time.Date(2026, 9, 14, 23, 30, 0, 0, time.UTC))

	for _, f := range obs.Fingerprints {
		if f.Source == models.FingerprintDHCPParamList {
			if want := "1,3,6,15,26,28,51,58,59,43,114,108"; f.Value != want {
				t.Errorf("parameter list = %q, want %q", f.Value, want)
			}
			return
		}
	}
	t.Fatalf("no parameter list recorded: %+v", obs.Fingerprints)
}

// parses as a MAC — and DHCPOFFER lines carry an address immediately before the real one.
func TestParseResolverLogIgnoresTheAddressBesideTheMAC(t *testing.T) {
	log := `Aug 10 20:14:58 hub dnsmasq-dhcp[1]: 99 vendor class: Ring
Aug 10 20:14:58 hub dnsmasq-dhcp[1]: 99 DHCPACK(br-vlan5) 192.168.100.100 aa:bb:cc:dd:ee:02 doorbell
`
	obs := linux.ParseResolverLog([]byte(log), time.Date(2026, 8, 10, 21, 0, 0, 0, time.UTC))

	if len(obs.Fingerprints) != 1 {
		t.Fatalf("got %d fingerprints, want 1: %+v", len(obs.Fingerprints), obs.Fingerprints)
	}
	if got := obs.Fingerprints[0].MAC; got != "aabbccddee02" {
		t.Errorf("MAC = %q; the address 192.168.100.100 is twelve digits and must not be "+
			"mistaken for one", got)
	}
}

// TestParseResolverLogDropsUnattributableOptions: options whose transaction never names a client
// are discarded rather than recorded against nobody.
func TestParseResolverLogDropsUnattributableOptions(t *testing.T) {
	log := "Aug 10 20:14:58 hub dnsmasq-dhcp[1]: abc vendor class: Orphan\n"
	obs := linux.ParseResolverLog([]byte(log), time.Date(2026, 8, 10, 21, 0, 0, 0, time.UTC))

	if len(obs.Fingerprints) != 0 {
		t.Errorf("recorded a fingerprint with no client: %+v", obs.Fingerprints)
	}
}

// TestParseResolverLogAnchorsTheYear: syslog stamps carry no year, so a December line read in
// January must not land eleven months in the future.
func TestParseResolverLogAnchorsTheYear(t *testing.T) {
	now := time.Date(2027, 1, 5, 10, 0, 0, 0, time.UTC)
	log := "Dec 28 23:59:01 hub dnsmasq[1]: query[A] example.com from 192.168.5.42\n"

	obs := linux.ParseResolverLog([]byte(log), now)
	if len(obs.Queries) != 1 {
		t.Fatalf("got %d queries", len(obs.Queries))
	}
	if got := obs.Queries[0].At.Year(); got != 2026 {
		t.Errorf("year = %d, want 2026 — a log line cannot be from the future", got)
	}
}

// TestParseResolverLogSurvivesJunk: a severed first line from a bounded tail read, and anything
// that is not dnsmasq, must not take the whole pass down.
func TestParseResolverLogSurvivesJunk(t *testing.T) {
	log := "nds.tplinkcloud.com from 192.168.5.42\n" +
		"Aug 10 20:15:00 hub sshd[9]: Accepted publickey for root\n" +
		"garbage\n" +
		"Aug 10 20:15:03 hub dnsmasq[1]: query[A] good.example from 192.168.5.42\n"

	obs := linux.ParseResolverLog([]byte(log), time.Date(2026, 8, 10, 21, 0, 0, 0, time.UTC))
	if len(obs.Queries) != 1 || obs.Queries[0].Domain != "good.example" {
		t.Errorf("junk lines were not skipped cleanly: %+v", obs.Queries)
	}
}
