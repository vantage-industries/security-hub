package linux

import (
	"strings"
	"testing"
)

// The appliance's own hostapd config, in the shape that hid the fault: a commented-out line above
// the live one, and a repeated setting where the last wins.
func TestDeclaredSetting(t *testing.T) {
	const hostapd = `
interface=wlan1
ssid=VantageOS-Setup
#wpa_psk_file=/etc/hostapd/wpa_psk
wpa_psk_file=/var/lib/securityhub/rendered/wpa-psk
`
	if got := DeclaredSetting(hostapd, "wpa_psk_file", '='); got != "/var/lib/securityhub/rendered/wpa-psk" {
		t.Errorf("got %q, want the live value rather than the commented one", got)
	}
	if got := DeclaredSetting(hostapd, "ctrl_interface", '='); got != "" {
		t.Errorf("got %q for a setting the config does not carry, want empty", got)
	}
	// wpa_psk_file_extra must not satisfy a lookup for wpa_psk_file.
	if got := DeclaredSetting("wpa_psk_file_extra=/tmp/x\n", "wpa_psk_file", '='); got != "" {
		t.Errorf("got %q, want empty — a prefix match is not a setting", got)
	}
}

// The exact 2026-08-10 failure: the API wrote one path while hostapd read another, for two hours,
// with every surface reporting success. This check is the only thing that compares the two ends.
func TestDaemonConfigChecksCatchAPathMismatch(t *testing.T) {
	checks := BuildDaemonConfigChecks(
		"/var/lib/securityhub/rendered/wpa-psk", // what hostapd reads
		"/var/lib/securityhub/rendered/reservations",
		Paths{
			HostapdPSKFile:      "/var/lib/securityhub/wpa-psk", // what the API writes
			DnsmasqReservations: "/var/lib/securityhub/rendered/reservations",
		},
	)

	byName := make(map[string]string, len(checks))
	ok := make(map[string]bool, len(checks))
	for _, c := range checks {
		byName[c.Name], ok[c.Name] = c.Detail, c.OK
	}

	if ok["hostapd:wpa_psk_file"] {
		t.Error("a psk path mismatch passed the check")
	}
	for _, want := range []string{"/var/lib/securityhub/rendered/wpa-psk", "/var/lib/securityhub/wpa-psk"} {
		if !strings.Contains(byName["hostapd:wpa_psk_file"], want) {
			t.Errorf("the detail must name both paths, missing %q: %q", want, byName["hostapd:wpa_psk_file"])
		}
	}
	if !ok["dnsmasq:dhcp-hostsfile"] {
		t.Errorf("matching reservation paths should pass: %q", byName["dnsmasq:dhcp-hostsfile"])
	}
}

// A daemon that declares nothing is the same fault wearing different clothes: the file is
// rendered correctly and read by nobody.
func TestDaemonConfigChecksCatchAnUndeclaredSetting(t *testing.T) {
	checks := BuildDaemonConfigChecks("", "", Paths{
		HostapdPSKFile:      "/var/lib/securityhub/rendered/wpa-psk",
		DnsmasqReservations: "/var/lib/securityhub/rendered/reservations",
	})
	for _, c := range checks {
		if c.OK {
			t.Errorf("%s passed while the daemon declares no such setting", c.Name)
		}
		if !strings.Contains(c.Detail, "renders") {
			t.Errorf("%s detail does not say what goes unread: %q", c.Name, c.Detail)
		}
	}
}

// Nothing configured on this side is not a fault to report — the mock backend and a hub that has
// not been pointed at these files yet both land here.
func TestDaemonConfigChecksStaySilentWhenUnconfigured(t *testing.T) {
	for _, c := range BuildDaemonConfigChecks("", "", Paths{}) {
		if !c.OK {
			t.Errorf("%s failed with nothing configured on either side: %q", c.Name, c.Detail)
		}
	}
}
