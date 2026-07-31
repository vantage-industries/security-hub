package models_test

import (
	"errors"
	"testing"

	"security-hub/internal/models"
)

func TestNormalizeMAC(t *testing.T) {
	tests := []struct {
		name  string
		in    string
		want  string
		isErr bool
	}{
		{name: "colon separated", in: "AA:BB:CC:DD:EE:FF", want: "aabbccddeeff"},
		{name: "already normalised", in: "aabbccddeeff", want: "aabbccddeeff"},
		{name: "hyphen separated", in: "aa-bb-cc-dd-ee-ff", want: "aabbccddeeff"},
		{name: "cisco dotted", in: "aabb.ccdd.eeff", want: "aabbccddeeff"},
		{name: "mixed case", in: "Aa:bB:Cc:dD:Ee:fF", want: "aabbccddeeff"},
		{name: "space separated", in: "aa bb cc dd ee ff", want: "aabbccddeeff"},

		{name: "too short", in: "aabbccddee", isErr: true},
		{name: "too long", in: "aabbccddeeff00", isErr: true},
		{name: "non-hex digit", in: "aabbccddeegg", isErr: true},
		{name: "empty", in: "", isErr: true},
		// A stray separator must not silently pad the value out to 12 digits.
		{name: "separators only", in: "::::::::::::", isErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := models.NormalizeMAC(tc.in)
			if tc.isErr {
				if !errors.Is(err, models.ErrInvalidMAC) {
					t.Fatalf("NormalizeMAC(%q) = %q, %v; want ErrInvalidMAC", tc.in, got, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("NormalizeMAC(%q): unexpected error %v", tc.in, err)
			}
			if got != tc.want {
				t.Errorf("NormalizeMAC(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestFormatMAC(t *testing.T) {
	if got, want := models.FormatMAC("aabbccddeeff"), "aa:bb:cc:dd:ee:ff"; got != want {
		t.Errorf("FormatMAC = %q, want %q", got, want)
	}
	// A malformed value is returned unchanged rather than mangled into a plausible-looking address.
	if got, want := models.FormatMAC("nope"), "nope"; got != want {
		t.Errorf("FormatMAC(%q) = %q, want it unchanged", "nope", got)
	}
}

// TestIsLocallyAdministered covers the bit that decides whether an OUI lookup happens at all
// (CLAUDE.md 7, 13.12). The locally administered bit is bit 1 of the first octet, so it is set for
// exactly the second-nibble values 2, 3, 6, 7, a, b, e and f — the boundary this table walks.
func TestIsLocallyAdministered(t *testing.T) {
	// Every possible second nibble, which is where the bit lives.
	set := map[byte]bool{
		'0': false, '1': false, '2': true, '3': true,
		'4': false, '5': false, '6': true, '7': true,
		'8': false, '9': false, 'a': true, 'b': true,
		'c': false, 'd': false, 'e': true, 'f': true,
	}

	for nibble, want := range set {
		mac := "a" + string(nibble) + "bbccddeeff"
		if got := models.IsLocallyAdministered(mac); got != want {
			t.Errorf("IsLocallyAdministered(%q) = %v, want %v", mac, got, want)
		}
	}

	// Real-world spot checks: vendor-assigned addresses from the lab inventory must not be
	// mistaken for randomised ones, or their OUI lookup would be skipped.
	for _, vendor := range []string{"5ce931000000", "286c07000000", "54ef44000000"} {
		if models.IsLocallyAdministered(vendor) {
			t.Errorf("%q is a vendor OUI but was reported as locally administered", vendor)
		}
	}

	if models.IsLocallyAdministered("short") {
		t.Error("a malformed MAC must report false, not panic or guess")
	}
}

func TestIsMulticast(t *testing.T) {
	if !models.IsMulticast("01005e000000") {
		t.Error("01:00:5e:... is the IPv4 multicast prefix and must report true")
	}
	if models.IsMulticast("aabbccddeeff") {
		t.Error("aa:bb:... has the group bit clear and must report false")
	}
}
