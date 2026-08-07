package linux

import (
	"strings"
	"testing"
)

func TestRenderPSKFile(t *testing.T) {
	out, err := RenderPSKFile([]PSKEntry{
		{PSKID: "psk-laptop", VLANID: 10, Passphrase: "correct-horse-battery"},
		{PSKID: "psk-tapo", VLANID: 50, Passphrase: "another-good-secret"},
	})
	if err != nil {
		t.Fatalf("RenderPSKFile: %v", err)
	}

	// hostapd reads keyid back on association, which is what identifies the device; vlanid is
	// what dynamic_vlan=2 acts on.
	for _, want := range []string{
		"vlanid=10 keyid=psk-laptop 00:00:00:00:00:00 correct-horse-battery",
		"vlanid=50 keyid=psk-tapo 00:00:00:00:00:00 another-good-secret",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing entry %q in:\n%s", want, out)
		}
	}
}

// A newline in a passphrase would inject an arbitrary extra entry — a credential granted a
// segment nobody assigned it. Rejecting beats escaping: there is no legitimate WPA passphrase
// containing one.
func TestRenderPSKFileRejectsInjection(t *testing.T) {
	for name, entry := range map[string]PSKEntry{
		"newline in passphrase": {PSKID: "psk-a", VLANID: 10, Passphrase: "good-secret\nvlanid=10 keyid=evil 00:00:00:00:00:00 hunter2000"},
		"space in keyid":        {PSKID: "psk a", VLANID: 10, Passphrase: "good-secret-here"},
		"newline in keyid":      {PSKID: "psk\na", VLANID: 10, Passphrase: "good-secret-here"},
		"passphrase too short":  {PSKID: "psk-a", VLANID: 10, Passphrase: "short"},
		"passphrase too long":   {PSKID: "psk-a", VLANID: 10, Passphrase: strings.Repeat("x", 64)},
		"no vlan":               {PSKID: "psk-a", VLANID: 0, Passphrase: "good-secret-here"},
		"no keyid":              {PSKID: "", VLANID: 10, Passphrase: "good-secret-here"},
	} {
		if _, err := RenderPSKFile([]PSKEntry{entry}); err == nil {
			t.Errorf("%s: expected the render to fail rather than write it", name)
		}
	}
}

func TestRenderPSKFileIsOrderIndependent(t *testing.T) {
	a := []PSKEntry{
		{PSKID: "psk-b", VLANID: 10, Passphrase: "secret-number-one"},
		{PSKID: "psk-a", VLANID: 50, Passphrase: "secret-number-two"},
	}
	first, err := RenderPSKFile(a)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	second, err := RenderPSKFile([]PSKEntry{a[1], a[0]})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if first != second {
		t.Error("reordering the input changed the output; the writer could not skip a no-op reload")
	}
}

// The file is the only place a passphrase exists — the database stores identifiers and segments
// but never secrets. Convergence therefore means reading them back, and a round trip that loses
// one would lock that device off the network.
func TestPSKFileRoundTrip(t *testing.T) {
	entries := []PSKEntry{
		{PSKID: "psk-laptop", VLANID: 10, Passphrase: "correct-horse-battery"},
		{PSKID: "psk-tapo", VLANID: 50, Passphrase: "another good secret"},
	}
	rendered, err := RenderPSKFile(entries)
	if err != nil {
		t.Fatalf("RenderPSKFile: %v", err)
	}

	secrets := ParsePSKFile(rendered)
	for _, e := range entries {
		if got := secrets[e.PSKID]; got != e.Passphrase {
			t.Errorf("round trip lost %s: got %q, want %q", e.PSKID, got, e.Passphrase)
		}
	}
	if len(secrets) != len(entries) {
		t.Errorf("parsed %d secrets, want %d", len(secrets), len(entries))
	}
}

// One unreadable line means one device may need a rotation; failing the whole parse would mean
// all of them do.
func TestParsePSKFileSkipsUnreadableLines(t *testing.T) {
	secrets := ParsePSKFile(`# Managed by SecurityHub
vlanid=10 keyid=psk-good 00:00:00:00:00:00 a-fine-passphrase
garbage
vlanid=50 nokeyid 00:00:00:00:00:00 orphaned

vlanid=40 keyid=psk-other 00:00:00:00:00:00 another-passphrase
`)
	if len(secrets) != 2 {
		t.Fatalf("parsed %d secrets, want the 2 readable ones: %v", len(secrets), secrets)
	}
	if secrets["psk-good"] != "a-fine-passphrase" {
		t.Errorf("psk-good = %q", secrets["psk-good"])
	}
	if secrets["psk-other"] != "another-passphrase" {
		t.Errorf("psk-other = %q", secrets["psk-other"])
	}
}

func TestParsePSKFileEmpty(t *testing.T) {
	if got := ParsePSKFile(""); len(got) != 0 {
		t.Errorf("empty file yielded %v", got)
	}
	if got := ParsePSKFile("# only a comment\n"); len(got) != 0 {
		t.Errorf("comment-only file yielded %v", got)
	}
}
