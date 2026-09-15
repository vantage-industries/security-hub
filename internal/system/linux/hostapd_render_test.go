package linux

import (
	"strings"
	"testing"

	"security-hub/internal/system"
)

func failOnWarn(t *testing.T) func(string, error) {
	t.Helper()
	return func(pskID string, reason error) {
		t.Errorf("entry %s was skipped unexpectedly: %v", pskID, reason)
	}
}

func TestRenderPSKFile(t *testing.T) {
	out := RenderPSKFile([]PSKEntry{
		{PSKID: "psk-laptop", VLANID: 10, Passphrase: "correct-horse-battery"},
		{PSKID: "psk-tapo", VLANID: 50, Passphrase: "another-good-secret"},
	}, failOnWarn(t))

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
func TestRenderPSKFileSkipsUnrenderableEntries(t *testing.T) {
	for name, entry := range map[string]PSKEntry{
		"newline in passphrase": {PSKID: "psk-a", VLANID: 10, Passphrase: "good-secret\nvlanid=10 keyid=evil 00:00:00:00:00:00 hunter2000"},
		"space in keyid":        {PSKID: "psk a", VLANID: 10, Passphrase: "good-secret-here"},
		"newline in keyid":      {PSKID: "psk\na", VLANID: 10, Passphrase: "good-secret-here"},
		"passphrase too short":  {PSKID: "psk-a", VLANID: 10, Passphrase: "short"},
		"passphrase too long":   {PSKID: "psk-a", VLANID: 10, Passphrase: strings.Repeat("x", 64)},
		"no vlan":               {PSKID: "psk-a", VLANID: 0, Passphrase: "good-secret-here"},
		"no keyid":              {PSKID: "", VLANID: 10, Passphrase: "good-secret-here"},
		"keyid too long":        {PSKID: strings.Repeat("k", maxKeyIDLen+1), VLANID: 10, Passphrase: "good-secret-here"},
	} {
		var warned int
		out := RenderPSKFile([]PSKEntry{entry}, func(string, error) { warned++ })
		if strings.Contains(out, "vlanid=") {
			t.Errorf("%s: expected the entry to be skipped, got:\n%s", name, out)
		}
		if warned != 1 {
			t.Errorf("%s: warned %d times, want exactly one naming the reason", name, warned)
		}
	}
}

// One entry hostapd would choke on must not cost every other device its credential: the render
// keeps going and the file still carries the rest.
func TestRenderPSKFileKeepsValidEntriesAlongsideABadOne(t *testing.T) {
	var skippedIDs []string
	out := RenderPSKFile([]PSKEntry{
		{PSKID: "psk-good", VLANID: 10, Passphrase: "correct-horse-battery"},
		{PSKID: "1d5da2df-e4d5-494e-8061-b6a563c5531c", VLANID: 5, Passphrase: "another-good-secret"},
	}, func(pskID string, _ error) { skippedIDs = append(skippedIDs, pskID) })

	if want := "vlanid=10 keyid=psk-good 00:00:00:00:00:00 correct-horse-battery"; !strings.Contains(out, want) {
		t.Errorf("the valid entry was lost with the invalid one:\n%s", out)
	}
	if strings.Contains(out, "1d5da2df") {
		t.Errorf("the over-long keyid was rendered:\n%s", out)
	}
	if len(skippedIDs) != 1 || skippedIDs[0] != "1d5da2df-e4d5-494e-8061-b6a563c5531c" {
		t.Errorf("skipped %v, want only the over-long keyid", skippedIDs)
	}
}

// The 36-character UUID that crash-looped hostapd 26 times on the appliance: KEYID_LEN is a
// 32-byte buffer, and an id that overruns it is a fatal config-parse error, not a skipped line.
func TestValidateKeyIDRejectsUUID(t *testing.T) {
	if err := validateKeyID("1d5da2df-e4d5-494e-8061-b6a563c5531c"); err == nil {
		t.Fatal("a 36-character UUID keyid was accepted; hostapd would refuse to start")
	}
	if err := validateKeyID(strings.Repeat("k", maxKeyIDLen)); err != nil {
		t.Errorf("%d characters is within hostapd's limit, but: %v", maxKeyIDLen, err)
	}
	if err := validateKeyID(strings.Repeat("k", maxKeyIDLen+1)); err == nil {
		t.Errorf("%d characters was accepted, one past hostapd's limit", maxKeyIDLen+1)
	}
}

// system.NewPSKID pins its own length and alphabet; what it cannot pin from there is that the
// renderer on this side agrees. An id the generator calls valid and the renderer then skips
// would drop a freshly enrolled device out of the psk file with only a warning.
func TestNewPSKIDPassesTheRenderersOwnCheck(t *testing.T) {
	for i := 0; i < 100; i++ {
		id, err := system.NewPSKID()
		if err != nil {
			t.Fatalf("NewPSKID: %v", err)
		}
		if err := validateKeyID(id); err != nil {
			t.Fatalf("NewPSKID produced %q, which the renderer rejects: %v", id, err)
		}
	}
}

func TestRenderPSKFileIsOrderIndependent(t *testing.T) {
	a := []PSKEntry{
		{PSKID: "psk-b", VLANID: 10, Passphrase: "secret-number-one"},
		{PSKID: "psk-a", VLANID: 50, Passphrase: "secret-number-two"},
	}
	first := RenderPSKFile(a, failOnWarn(t))
	second := RenderPSKFile([]PSKEntry{a[1], a[0]}, failOnWarn(t))
	if first != second {
		t.Error("reordering the input changed the output; the writer could not skip a no-op reload")
	}
}

// The file is the only place a passphrase exists — the database stores identifiers and segments
// but never secrets. Convergence therefore means reading them back, and a round trip that loses
// one would lock that device off the network.
func TestPSKFileRoundTrip(t *testing.T) {
	first, err := system.NewPSKID()
	if err != nil {
		t.Fatalf("NewPSKID: %v", err)
	}
	second, err := system.NewPSKID()
	if err != nil {
		t.Fatalf("NewPSKID: %v", err)
	}
	entries := []PSKEntry{
		{PSKID: first, VLANID: 10, Passphrase: "correct-horse-battery"},
		{PSKID: second, VLANID: 50, Passphrase: "another good secret"},
	}
	rendered := RenderPSKFile(entries, failOnWarn(t))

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
