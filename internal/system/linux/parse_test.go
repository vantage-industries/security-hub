package linux

import (
	"strings"
	"testing"
	"time"

	"security-hub/internal/system"
)

// procStatusFixture is the relevant slice of a real /proc/self/status. CapEff here carries
// cap_net_admin (bit 12) and cap_sys_boot (bit 22) but not cap_net_raw (bit 13).
const procStatusFixture = `Name:	securityhub-api
Umask:	0022
State:	S (sleeping)
CapInh:	0000000000000000
CapPrm:	0000000000401000
CapEff:	0000000000401000
CapBnd:	000001ffffffffff
CapAmb:	0000000000000000
`

func TestParseCapEff(t *testing.T) {
	mask, err := ParseCapEff(procStatusFixture)
	if err != nil {
		t.Fatalf("ParseCapEff: %v", err)
	}
	if mask != 0x401000 {
		t.Fatalf("mask = %#x, want 0x401000", mask)
	}
	if !HasCapability(mask, CapNetAdmin) {
		t.Error("cap_net_admin (bit 12) should be set")
	}
	if HasCapability(mask, CapKill) {
		t.Error("cap_kill (bit 5) should not be set")
	}
	if !HasCapability(mask, CapSysBoot) {
		t.Error("cap_sys_boot (bit 22) should be set")
	}
}

func TestParseCapEffRootMask(t *testing.T) {
	mask, err := ParseCapEff("CapEff:\t000001ffffffffff\n")
	if err != nil {
		t.Fatalf("ParseCapEff: %v", err)
	}
	for bit, name := range CapabilityNames {
		if !HasCapability(mask, bit) {
			t.Errorf("root mask should include %s", name)
		}
	}
}

func TestParseCapEffMissingLine(t *testing.T) {
	if _, err := ParseCapEff("Name:\tinit\n"); err == nil {
		t.Fatal("expected an error for a status without CapEff")
	}
}

func TestParseCapEffGarbage(t *testing.T) {
	if _, err := ParseCapEff("CapEff:\tnot-hex\n"); err == nil {
		t.Fatal("expected an error for a non-hex mask")
	}
}

func TestHasCapabilityOutOfRange(t *testing.T) {
	if HasCapability(^uint64(0), 64) {
		t.Fatal("bit 64 must never report as set")
	}
}

// procModulesFixture mirrors the probed Pi 5 image: nf_tables loaded but unused, x_tables with
// dependents (the legacy masquerade placeholder).
const procModulesFixture = `nf_tables 372736 0 - Live 0x0000000000000000
x_tables 65536 9 iptable_nat,xt_MASQUERADE, Live 0x0000000000000000
brcmfmac 434176 0 - Live 0x0000000000000000
`

func TestParseModules(t *testing.T) {
	modules := ParseModules(procModulesFixture)
	for _, want := range []string{"nf_tables", "x_tables", "brcmfmac"} {
		if !modules[want] {
			t.Errorf("module %s should be reported as loaded", want)
		}
	}
	if modules["iptable_nat"] {
		t.Error("dependent lists must not be parsed as module names")
	}
	if len(ParseModules("")) != 0 {
		t.Error("empty input should yield no modules")
	}
}

func TestParseUptime(t *testing.T) {
	seconds, err := ParseUptime("53064.20 208079.53\n")
	if err != nil {
		t.Fatalf("ParseUptime: %v", err)
	}
	if seconds != 53064.20 {
		t.Fatalf("uptime = %v, want 53064.20", seconds)
	}
	if _, err := ParseUptime(""); err == nil {
		t.Error("empty uptime should error")
	}
	if _, err := ParseUptime("-5 1"); err == nil {
		t.Error("negative uptime should error")
	}
}

func TestParseLoadAvg(t *testing.T) {
	load, err := ParseLoadAvg("0.12 0.18 0.22 1/223 4142\n")
	if err != nil {
		t.Fatalf("ParseLoadAvg: %v", err)
	}
	if load != 0.12 {
		t.Fatalf("load = %v, want 0.12", load)
	}
	if _, err := ParseLoadAvg("junk"); err == nil {
		t.Error("non-numeric loadavg should error")
	}
}

const memInfoFixture = `MemTotal:        1893980 kB
MemFree:          634512 kB
MemAvailable:    1420924 kB
Buffers:           88248 kB
`

func TestParseMemInfo(t *testing.T) {
	total, available, err := ParseMemInfo(memInfoFixture)
	if err != nil {
		t.Fatalf("ParseMemInfo: %v", err)
	}
	if total != 1893980*1024 {
		t.Errorf("total = %d, want %d", total, 1893980*1024)
	}
	if available != 1420924*1024 {
		t.Errorf("available = %d, want MemAvailable %d, not MemFree", available, 1420924*1024)
	}
}

func TestParseMemInfoFallsBackToMemFree(t *testing.T) {
	_, available, err := ParseMemInfo("MemTotal: 1000 kB\nMemFree: 400 kB\n")
	if err != nil {
		t.Fatalf("ParseMemInfo: %v", err)
	}
	if available != 400*1024 {
		t.Errorf("available = %d, want the MemFree fallback %d", available, 400*1024)
	}
}

func TestParseMemInfoWithoutTotalErrors(t *testing.T) {
	if _, _, err := ParseMemInfo("MemFree: 400 kB\n"); err == nil {
		t.Fatal("meminfo without MemTotal should error")
	}
}

func TestBuildPreflightChecksReadyPath(t *testing.T) {
	paths := Paths{
		DnsmasqLeases:  "/var/lib/misc/dnsmasq.leases",
		SuricataEve:    "/var/log/suricata/eve.json",
		HostapdControl: "/var/run/hostapd",
	}
	allowed := []string{"/usr/sbin/hostapd_cli", "/usr/sbin/iptables", "/usr/sbin/nft"}
	checks := BuildPreflightChecks(
		allowed,
		[]string{"/usr/sbin/iptables"}, // the probed image: nft shipped, iptables retired
		map[string]bool{"nf_tables": true, "x_tables": true},
		1<<CapNetAdmin|1<<CapSysBoot, nil,
		paths,
		map[string]bool{
			paths.DnsmasqLeases:  true,
			paths.SuricataEve:    true,
			paths.HostapdControl: true,
		},
	)

	byName := make(map[string]struct {
		ok, optional bool
	}, len(checks))
	for _, c := range checks {
		byName[c.Name] = struct{ ok, optional bool }{c.OK, c.Optional}
	}

	if got := byName["/usr/sbin/iptables"]; got.ok || !got.optional {
		t.Errorf("iptables: got ok=%v optional=%v, want a failing optional check", got.ok, got.optional)
	}
	// nft carries every firewall write; a missing one must block the report, not degrade it.
	if got := byName["/usr/sbin/nft"]; !got.ok || got.optional {
		t.Errorf("nft: got ok=%v optional=%v, want a passing required check", got.ok, got.optional)
	}
	if got := byName["/usr/sbin/hostapd_cli"]; !got.ok || got.optional {
		t.Errorf("hostapd_cli: got ok=%v optional=%v, want a passing required check", got.ok, got.optional)
	}
	if got := byName["path:"+paths.SuricataEve]; !got.ok {
		t.Error("existing suricata path should pass")
	}

	// The exact state of the probed hub — only the retired iptables missing — must still count
	// as Ready: nothing non-optional failed.
	report := systemReportFrom(checks)
	if !report.Ready {
		t.Errorf("report should be Ready when only optional checks fail: %+v", checks)
	}
}

// VantageOS ships no polkit, so systemd refuses `systemctl kill -s HUP dnsmasq` from the
// securityhub user and dnsmasq — running as nobody — cannot be signalled directly without
// CAP_KILL. The reservation file is still written, so a static IP reads as applied everywhere
// while doing nothing until dnsmasq restarts. The check exists so that degradation is visible on
// GET /system/status rather than found by an operator.
func TestBuildPreflightChecksNamesTheUnsignallableDnsmasq(t *testing.T) {
	checks := BuildPreflightChecks(nil, nil, nil, 1<<CapNetAdmin|1<<CapSysBoot, nil, Paths{}, nil)

	var found bool
	for _, c := range checks {
		if c.Name != "cap:kill" {
			continue
		}
		found = true
		if c.OK {
			t.Error("cap:kill reported OK with a mask that does not hold it")
		}
		if !c.Optional {
			t.Error("cap:kill must stay optional: one feature degrades, the backend still works")
		}
		if !strings.Contains(c.Detail, "dnsmasq") {
			t.Errorf("cap:kill detail does not name the consequence: %q", c.Detail)
		}
	}
	if !found {
		t.Fatalf("no cap:kill check was produced: %+v", checks)
	}

	// It is a warning, not a readiness failure — a permanently unready appliance is one nobody
	// looks at.
	if report := systemReportFrom(checks); !report.Ready {
		t.Error("a missing CAP_KILL must not clear Ready")
	}
}

func TestBuildPreflightChecksMissingPathClearsReady(t *testing.T) {
	paths := Paths{DnsmasqLeases: "/nonexistent/dnsmasq.leases"}
	checks := BuildPreflightChecks(nil, nil, nil, 0, nil, paths, map[string]bool{})

	report := systemReportFrom(checks)
	if report.Ready {
		t.Fatal("a missing required path must clear Ready")
	}
	var found bool
	for _, c := range checks {
		if c.Name == "path:/nonexistent/dnsmasq.leases" && !c.OK && strings.Contains(c.Detail, "system.paths") {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing path should produce a named failing check pointing at config: %+v", checks)
	}
}

func TestBuildPreflightChecksCapProbeFailure(t *testing.T) {
	checks := BuildPreflightChecks(nil, nil, nil, 0, errTest, Paths{}, nil)
	var found bool
	for _, c := range checks {
		if c.Name == "cap:probe" && !c.OK && c.Optional {
			found = true
		}
		if strings.HasPrefix(c.Name, "cap:") && c.Name != "cap:probe" {
			t.Errorf("individual capability checks must not render when the probe failed: %s", c.Name)
		}
	}
	if !found {
		t.Fatal("a failed capability probe should surface as its own optional check")
	}
}

var errTest = &testError{}

type testError struct{}

func (*testError) Error() string { return "boom" }

// systemReportFrom runs the same Ready computation the production report does.
func systemReportFrom(checks []system.PreflightCheck) system.PreflightReport {
	report := system.PreflightReport{Backend: "linux", Checks: checks}
	report.Finalize(time.Now().UTC())
	return report
}
