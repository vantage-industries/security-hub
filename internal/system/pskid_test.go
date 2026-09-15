package system

import (
	"strings"
	"testing"
)

// A 36-character UUID keyid made hostapd exit with "PSK keyid too long" and crash-loop both
// radios 26 times on the appliance. Every id this mints must clear that limit with room to
// spare, whichever backend minted it.
func TestNewPSKIDFitsHostapdKeyIDBuffer(t *testing.T) {
	seen := make(map[string]bool, 256)
	for i := 0; i < 256; i++ {
		id, err := NewPSKID()
		if err != nil {
			t.Fatalf("NewPSKID: %v", err)
		}
		if len(id) > MaxPSKIDLen {
			t.Fatalf("id %q is %d characters, hostapd accepts at most %d", id, len(id), MaxPSKIDLen)
		}
		if !strings.HasPrefix(id, "psk-") {
			t.Errorf("id %q lost its prefix; the psk file becomes unreadable by eye", id)
		}
		if seen[id] {
			t.Fatalf("id %q minted twice in %d draws", id, i+1)
		}
		seen[id] = true
	}
}

// The id is written to wpa_psk_file as a space-delimited field and read back by the observer to
// attribute a station. A space or a control character would split the line.
func TestNewPSKIDHasNoFieldBreak(t *testing.T) {
	id, err := NewPSKID()
	if err != nil {
		t.Fatalf("NewPSKID: %v", err)
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-':
		default:
			t.Fatalf("id %q contains %q, which hostapd would read as a field break", id, r)
		}
	}
}
