package linux

import (
	"testing"
	"time"
)

// ipsetSaveFixture mirrors a real `ipset save sh_inet_win` dump: the create line, two live
// members with remaining timeouts, and lines the parser must refuse — garbage, a non-IP
// member, and a member whose timeout is not a number.
const ipsetSaveFixture = `create sh_inet_win hash:ip family inet hashsize 1024 maxelem 65536 timeout 3600
add sh_inet_win 192.168.50.101 timeout 1742
add sh_inet_win 192.168.30.7 timeout 60
this line is garbage
add sh_inet_win not-an-ip timeout 5
add sh_inet_win 192.168.10.9 timeout NaN
`

func TestParseIpsetSave(t *testing.T) {
	now := time.Date(2026, 8, 6, 12, 0, 0, 0, time.UTC)
	windows := ParseIpsetSave(ipsetSaveFixture, now)

	if len(windows) != 2 {
		t.Fatalf("got %d windows, want 2: %+v", len(windows), windows)
	}
	if windows[0].IPAddress != "192.168.50.101" {
		t.Errorf("windows[0].IPAddress = %q, want 192.168.50.101", windows[0].IPAddress)
	}
	if want := now.Add(1742 * time.Second); !windows[0].ExpiresAt.Equal(want) {
		t.Errorf("windows[0].ExpiresAt = %v, want now+1742s (%v) — timeout is remaining seconds",
			windows[0].ExpiresAt, want)
	}
	if windows[1].IPAddress != "192.168.30.7" {
		t.Errorf("windows[1].IPAddress = %q, want 192.168.30.7", windows[1].IPAddress)
	}
	if want := now.Add(60 * time.Second); !windows[1].ExpiresAt.Equal(want) {
		t.Errorf("windows[1].ExpiresAt = %v, want now+60s (%v)", windows[1].ExpiresAt, want)
	}
}

func TestParseIpsetSaveKeepsNonExpiringEntry(t *testing.T) {
	now := time.Date(2026, 8, 6, 12, 0, 0, 0, time.UTC)
	windows := ParseIpsetSave("add sh_inet_win 192.168.20.4\n", now)

	if len(windows) != 1 {
		t.Fatalf("got %d windows, want 1: %+v", len(windows), windows)
	}
	if !windows[0].ExpiresAt.IsZero() {
		t.Errorf("a member without a timeout must surface with a zero ExpiresAt, got %v",
			windows[0].ExpiresAt)
	}
}

func TestParseIpsetSaveEmptyOutput(t *testing.T) {
	windows := ParseIpsetSave("", time.Now().UTC())
	if len(windows) != 0 {
		t.Fatalf("empty output should yield no windows, got %+v", windows)
	}
	if windows == nil {
		t.Fatal("empty output should yield an empty slice, not nil")
	}
}
