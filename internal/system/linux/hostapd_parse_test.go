package linux

import (
	"testing"
	"time"
)

// allStaFixture mirrors real `hostapd_cli all_sta` output: the interface banner, then one
// WPA3-SAE phone with a keyid and a dynamic VLAN, then a legacy WPA2 station that reports no
// signal, no keyid, no vlan_id and no inactive_msec. The supported_rates value is the
// space-separated hex-byte list that must never be mistaken for a station header.
const allStaFixture = `Selected interface 'wlan0'
B8:27:EB:12:34:56
flags=[AUTH][ASSOC][AUTHORIZED][WMM][HT][MFP]
aid=1
capability=0x1431
listen_interval=20
supported_rates=8c 12 98 24 b0 48 60 6c
timeout_next=NULLFUNC POLL
dot11RSNAStatsVersion=1
dot11RSNAStatsSelectedPairwiseCipher=00-0f-ac-4
AKMSuiteSelector=00-0F-AC-8
connected_time=2735
inactive_msec=1200
rx_bytes=15482112
tx_bytes=3221998
signal=-47
keyid=psk-phone-01
vlan_id=10
28:6c:07:aa:bb:cc
flags=[AUTH][ASSOC][AUTHORIZED][SHORT_PREAMBLE]
aid=2
supported_rates=82 84 8b 96
AKMSuiteSelector=00-0f-ac-2
connected_time=90061
rx_bytes=1024
tx_bytes=2048
`

func TestParseAllSta(t *testing.T) {
	now := time.Date(2026, 8, 6, 12, 0, 0, 0, time.UTC)
	stations := ParseAllSta(allStaFixture, now)
	if len(stations) != 2 {
		t.Fatalf("got %d stations, want 2: %+v", len(stations), stations)
	}

	phone := stations[0]
	if phone.MAC != "b827eb123456" {
		t.Errorf("MAC = %q, want normalised separator-free lowercase b827eb123456", phone.MAC)
	}
	if phone.PSKID != "psk-phone-01" {
		t.Errorf("PSKID = %q, want the keyid value psk-phone-01", phone.PSKID)
	}
	if phone.VLANID != 10 {
		t.Errorf("VLANID = %d, want 10", phone.VLANID)
	}
	if phone.SignalDBM != -47 {
		t.Errorf("SignalDBM = %d, want -47", phone.SignalDBM)
	}
	if !phone.IsAuthorized {
		t.Error("[AUTHORIZED] flag should set IsAuthorized")
	}
	if !phone.SupportedPMF {
		t.Error("[MFP] flag should set SupportedPMF")
	}
	if phone.NegotiatedAKM != "wpa3-sae" {
		t.Errorf("NegotiatedAKM = %q, want wpa3-sae from 00-0F-AC-8", phone.NegotiatedAKM)
	}
	if want := now.Add(-2735 * time.Second); !phone.ConnectedAt.Equal(want) {
		t.Errorf("ConnectedAt = %v, want now-2735s = %v", phone.ConnectedAt, want)
	}
	if want := now.Add(-1200 * time.Millisecond); !phone.LastActivity.Equal(want) {
		t.Errorf("LastActivity = %v, want now-1200ms = %v", phone.LastActivity, want)
	}
	if phone.RxBytes != 15482112 || phone.TxBytes != 3221998 {
		t.Errorf("rx/tx = %d/%d, want 15482112/3221998", phone.RxBytes, phone.TxBytes)
	}

	legacy := stations[1]
	if legacy.MAC != "286c07aabbcc" {
		t.Errorf("MAC = %q, want 286c07aabbcc", legacy.MAC)
	}
	if legacy.NegotiatedAKM != "wpa2-psk" {
		t.Errorf("NegotiatedAKM = %q, want wpa2-psk from 00-0f-ac-2", legacy.NegotiatedAKM)
	}
	if legacy.SignalDBM != 0 {
		t.Errorf("SignalDBM = %d, want 0 when the station reports no signal", legacy.SignalDBM)
	}
	if legacy.PSKID != "" || legacy.VLANID != 0 {
		t.Errorf("keyid/vlan_id absent, got PSKID=%q VLANID=%d", legacy.PSKID, legacy.VLANID)
	}
	if legacy.SupportedPMF {
		t.Error("no [MFP] flag, SupportedPMF should stay false")
	}
	if !legacy.IsAuthorized {
		t.Error("[AUTHORIZED] flag should set IsAuthorized")
	}
	if !legacy.LastActivity.IsZero() {
		t.Errorf("no inactive_msec, LastActivity should stay zero, got %v", legacy.LastActivity)
	}
	if want := now.Add(-90061 * time.Second); !legacy.ConnectedAt.Equal(want) {
		t.Errorf("ConnectedAt = %v, want now-90061s = %v", legacy.ConnectedAt, want)
	}
}

func TestParseAllStaEmpty(t *testing.T) {
	now := time.Date(2026, 8, 6, 12, 0, 0, 0, time.UTC)
	if got := ParseAllSta("", now); len(got) != 0 {
		t.Errorf("empty output should yield no stations, got %+v", got)
	}
	// No associations: hostapd_cli prints only the banner.
	if got := ParseAllSta("Selected interface 'wlan0'\n", now); len(got) != 0 {
		t.Errorf("banner-only output should yield no stations, got %+v", got)
	}
}

func TestParseAllStaSkipsGarbageBlock(t *testing.T) {
	now := time.Date(2026, 8, 6, 12, 0, 0, 0, time.UTC)
	// The first block's header is not a MAC, so the block is dropped whole — its flags line
	// must not leak into the station that follows.
	const garbage = `zz:zz:zz:zz:zz:zz
flags=[AUTH][ASSOC][AUTHORIZED]
connected_time=500
aa:bb:cc:dd:ee:ff
flags=[AUTH][ASSOC]
connected_time=10
`
	stations := ParseAllSta(garbage, now)
	if len(stations) != 1 {
		t.Fatalf("got %d stations, want 1: %+v", len(stations), stations)
	}
	st := stations[0]
	if st.MAC != "aabbccddeeff" {
		t.Errorf("MAC = %q, want aabbccddeeff", st.MAC)
	}
	if st.IsAuthorized {
		t.Error("the orphaned [AUTHORIZED] flags line must not attach to the next station")
	}
	if want := now.Add(-10 * time.Second); !st.ConnectedAt.Equal(want) {
		t.Errorf("ConnectedAt = %v, want now-10s = %v", st.ConnectedAt, want)
	}
}

func TestParseAllStaDropsUnparseableFieldsNotStations(t *testing.T) {
	now := time.Date(2026, 8, 6, 12, 0, 0, 0, time.UTC)
	const noisy = `aa:bb:cc:dd:ee:ff
connected_time=not-a-number
signal=deep
rx_bytes=-3
flags=[AUTH][ASSOC][AUTHORIZED]
`
	stations := ParseAllSta(noisy, now)
	if len(stations) != 1 {
		t.Fatalf("got %d stations, want 1: %+v", len(stations), stations)
	}
	st := stations[0]
	if !st.ConnectedAt.IsZero() || st.SignalDBM != 0 || st.RxBytes != 0 {
		t.Errorf("unparseable fields should be dropped alone, got %+v", st)
	}
	if !st.IsAuthorized {
		t.Error("valid fields after a bad one must still apply")
	}
}
