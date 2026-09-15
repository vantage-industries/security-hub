package linux

import (
	"testing"
	"time"
)

// nftSetJSON is the shape `nft -j list set ip vantageos iot_window` returns: a metainfo node
// followed by the set node, each member carrying its configured timeout and the seconds it has
// left. The appliance declares quarantine_window, cam_window and iot_window exactly this way.
const nftSetJSON = `{"nftables": [
  {"metainfo": {"version": "1.1.5", "release_name": "Commodore Bullmoose", "json_schema_version": 1}},
  {"set": {
    "family": "ip", "name": "iot_window", "table": "vantageos", "type": "ipv4_addr",
    "handle": 12, "flags": ["timeout"],
    "elem": [
      {"elem": {"val": "192.168.50.11", "timeout": 1800, "expires": 1742}},
      {"elem": {"val": "192.168.50.12", "timeout": 3600, "expires": 60}}
    ]
  }}
]}`

func TestParseNftSetElements(t *testing.T) {
	now := time.Date(2026, 8, 7, 12, 0, 0, 0, time.UTC)

	windows, err := ParseNftSetElements([]byte(nftSetJSON), 50, now)
	if err != nil {
		t.Fatalf("ParseNftSetElements: %v", err)
	}
	if len(windows) != 2 {
		t.Fatalf("got %d windows, want 2: %+v", len(windows), windows)
	}

	first := windows[0]
	if first.IPAddress != "192.168.50.11" {
		t.Errorf("IPAddress = %q, want 192.168.50.11", first.IPAddress)
	}
	if first.VLANID != 50 {
		t.Errorf("VLANID = %d, want 50", first.VLANID)
	}
	// "expires" is what remains, "timeout" is what was configured. Using the latter would
	// report a window that has been running for a minute as if it had just been granted.
	if want := now.Add(1742 * time.Second); !first.ExpiresAt.Equal(want) {
		t.Errorf("ExpiresAt = %s, want %s (from expires, not timeout)", first.ExpiresAt, want)
	}
}

func TestParseNftSetElementsFallsBackToTimeout(t *testing.T) {
	const noExpires = `{"nftables":[{"set":{"name":"cam_window","elem":[
	  {"elem":{"val":"192.168.40.11","timeout":900}}]}}]}`

	now := time.Date(2026, 8, 7, 12, 0, 0, 0, time.UTC)
	windows, err := ParseNftSetElements([]byte(noExpires), 40, now)
	if err != nil {
		t.Fatalf("ParseNftSetElements: %v", err)
	}
	if len(windows) != 1 {
		t.Fatalf("got %d windows, want 1", len(windows))
	}
	if want := now.Add(900 * time.Second); !windows[0].ExpiresAt.Equal(want) {
		t.Errorf("ExpiresAt = %s, want %s", windows[0].ExpiresAt, want)
	}
}

// A member with no timeout at all should still be reported, with a zero expiry. Every element
// of a window set is supposed to expire; a permanent one is a bug in whatever wrote it, and
// hiding it would hide an address with indefinite internet access.
func TestParseNftSetElementsKeepsPermanentMembers(t *testing.T) {
	const permanent = `{"nftables":[{"set":{"name":"cloud_allow","elem":["1.1.1.1",
	  {"elem":{"val":"192.168.30.11"}}]}}]}`

	windows, err := ParseNftSetElements([]byte(permanent), 30, time.Now().UTC())
	if err != nil {
		t.Fatalf("ParseNftSetElements: %v", err)
	}
	if len(windows) != 2 {
		t.Fatalf("got %d windows, want both the bare and the wrapped member: %+v", len(windows), windows)
	}
	for _, w := range windows {
		if !w.ExpiresAt.IsZero() {
			t.Errorf("%s should carry a zero expiry, got %s", w.IPAddress, w.ExpiresAt)
		}
	}
}

func TestParseNftSetElementsEmptySet(t *testing.T) {
	const empty = `{"nftables":[{"metainfo":{"version":"1.1.5"}},{"set":{"name":"iot_window"}}]}`

	windows, err := ParseNftSetElements([]byte(empty), 50, time.Now().UTC())
	if err != nil {
		t.Fatalf("ParseNftSetElements: %v", err)
	}
	if len(windows) != 0 {
		t.Fatalf("an empty set should yield no windows, got %+v", windows)
	}
}

func TestParseNftSetElementsRejectsGarbage(t *testing.T) {
	if _, err := ParseNftSetElements([]byte("not json"), 50, time.Now().UTC()); err == nil {
		t.Fatal("expected an error for unparseable output")
	}
}

func TestWindowSetName(t *testing.T) {
	// The deployed appliance's set names, derived from the VLAN machine names in the seed.
	for name, want := range map[string]string{
		"quarantine": "quarantine_window",
		"cam":        "cam_window",
		"iot":        "iot_window",
	} {
		if got := WindowSetName(name); got != want {
			t.Errorf("WindowSetName(%q) = %q, want %q", name, got, want)
		}
	}
}
