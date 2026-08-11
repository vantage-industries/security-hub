package linux

import (
	"testing"
)

// The appliance's per-device-PSK BSS, in the shape it ships in.
const wlan1Conf = `
interface=wlan1
driver=nl80211
ssid=VantageOS-Setup
hw_mode=g
channel=6
wpa=2
wpa_key_mgmt=WPA-PSK SAE
rsn_pairwise=CCMP
ieee80211w=1
wpa_psk_file=/var/lib/securityhub/rendered/wpa-psk
dynamic_vlan=2
`

const wlan0Conf = `
interface=wlan0
ssid=VantageOS-Guest
hw_mode=a
channel=36
wpa=2
wpa_key_mgmt=SAE
ieee80211w=2
`

func TestParseRadioSettings(t *testing.T) {
	got := ParseRadioSettings(wlan1Conf)
	if got.SSID != "VantageOS-Setup" {
		t.Errorf("ssid = %q, want VantageOS-Setup", got.SSID)
	}
	if got.SecurityMode != "wpa2_wpa3_mixed" {
		t.Errorf("security_mode = %q; WPA-PSK alongside SAE is the mixed mode", got.SecurityMode)
	}
	if !got.PMFEnabled || got.PMFRequired {
		t.Errorf("ieee80211w=1 is optional PMF, got enabled=%v required=%v",
			got.PMFEnabled, got.PMFRequired)
	}
	if got.Channel != 6 || got.Band != "2_4" {
		t.Errorf("channel/band = %d/%q, want 6/2_4", got.Channel, got.Band)
	}

	guest := ParseRadioSettings(wlan0Conf)
	if guest.SecurityMode != "wpa3" || !guest.PMFRequired {
		t.Errorf("SAE with ieee80211w=2 is wpa3 with PMF required, got %q required=%v",
			guest.SecurityMode, guest.PMFRequired)
	}
	if guest.Band != "5" {
		t.Errorf("hw_mode=a is the 5 GHz band, got %q", guest.Band)
	}
}

// A config that declares nothing must read as unknown, never as a set of zero values that would
// then be reported as divergence against the record.
func TestParseRadioSettingsOnASilentConfig(t *testing.T) {
	got := ParseRadioSettings("# nothing here\n")
	if got.SSID != "" || got.SecurityMode != "" || got.Band != "" || got.Channel != 0 {
		t.Errorf("a silent config produced values: %+v", got)
	}
}

// The two radios run two SSIDs; picking the wrong file would report the guest network as the
// per-device-PSK one and vice versa.
func TestSelectHostapdConfigPicksTheConfiguredInterface(t *testing.T) {
	files := map[string]string{
		"/etc/hostapd/wlan0.conf": wlan0Conf,
		"/etc/hostapd/wlan1.conf": wlan1Conf,
	}

	path, text := SelectHostapdConfig(files, "wlan1")
	if path != "/etc/hostapd/wlan1.conf" {
		t.Fatalf("picked %q, want the file declaring interface=wlan1", path)
	}
	if ssid := ParseRadioSettings(text).SSID; ssid != "VantageOS-Setup" {
		t.Errorf("read ssid %q from the wlan1 config", ssid)
	}

	// No file claims this interface: reporting one of them anyway would be a confident wrong
	// answer, which is worse than none.
	if path, _ := SelectHostapdConfig(files, "wlan7"); path != "" {
		t.Errorf("picked %q for an interface no config declares", path)
	}
}

// A single unnamed config is the common hostapd layout, and it is unambiguous.
func TestSelectHostapdConfigFallsBackToTheOnlyFile(t *testing.T) {
	files := map[string]string{"/etc/hostapd/hostapd.conf": "ssid=Solo\nchannel=1\n"}
	path, text := SelectHostapdConfig(files, "wlan1")
	if path != "/etc/hostapd/hostapd.conf" || ParseRadioSettings(text).SSID != "Solo" {
		t.Errorf("a lone config was not used: %q", path)
	}
}
