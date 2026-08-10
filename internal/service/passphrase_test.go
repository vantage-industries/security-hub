package service_test

import (
	"errors"
	"strings"
	"testing"

	"security-hub/internal/models"
	"security-hub/internal/service"
)

// The whole reason this file exists: a device passphrase is typed by a person into a camera's
// setup app. The previous generator emitted 43 characters of mixed-case base64 — unimprovable as
// a secret, unusable as something to type, and the second property is what decides whether a
// device ever reaches the network.

func TestGeneratedPassphraseIsTypable(t *testing.T) {
	psk, err := service.GeneratePassphrase(service.DefaultDevicePSKLength)
	if err != nil {
		t.Fatalf("GeneratePassphrase: %v", err)
	}

	if len(psk) != 12 {
		t.Errorf("length = %d, want 12 — the point of the exercise is that a person retypes it", len(psk))
	}
	if psk != strings.ToLower(psk) {
		t.Errorf("%q contains uppercase; tracking case is exactly what produces a mistyped key", psk)
	}
	for _, r := range psk {
		if strings.ContainsRune("01lIoO", r) {
			t.Errorf("%q contains %q, which is confusable with another character", psk, r)
		}
		if r < 32 || r > 126 {
			t.Errorf("%q contains a character WPA cannot carry", psk)
		}
	}
}

// Short enough to type is only acceptable if it is still long enough to resist an offline attack
// on a captured handshake. 12 characters of a 31-character alphabet is ~59 bits.
func TestGeneratedPassphraseKeepsRealEntropy(t *testing.T) {
	if bits := service.PassphraseEntropyBits(12); bits < 55 {
		t.Errorf("a 12-character key gives %d bits; that is not enough to hand out as a WPA key", bits)
	}
	// The WPA floor must still clear the shipped MinPSKEntropy default of 20 bits, or the default
	// configuration would refuse its own shortest legal key.
	if err := service.ValidateDevicePSKLength(service.MinPassphraseLength, 20); err != nil {
		t.Errorf("the shortest WPA-legal key fails the default entropy floor: %v", err)
	}
}

func TestGeneratedPassphrasesDiffer(t *testing.T) {
	seen := make(map[string]struct{}, 200)
	for range 200 {
		psk, err := service.GeneratePassphrase(12)
		if err != nil {
			t.Fatalf("GeneratePassphrase: %v", err)
		}
		if _, dup := seen[psk]; dup {
			t.Fatalf("generated %q twice in 200 draws", psk)
		}
		seen[psk] = struct{}{}
	}
}

// WPA's bounds are not advice: outside them hostapd rejects the wpa_psk_file line, which fails the
// render of the whole credential file and takes every other device's key with it.
func TestPassphraseLengthBoundsAreWPAs(t *testing.T) {
	for _, length := range []int{0, 7, 64, 100} {
		if _, err := service.GeneratePassphrase(length); !errors.Is(err, service.ErrPassphraseLength) {
			t.Errorf("GeneratePassphrase(%d) = %v, want ErrPassphraseLength", length, err)
		}
	}
	for _, length := range []int{8, 12, 63} {
		if _, err := service.GeneratePassphrase(length); err != nil {
			t.Errorf("GeneratePassphrase(%d): %v", length, err)
		}
	}
}

func TestValidateOperatorSuppliedPassphrase(t *testing.T) {
	tests := []struct {
		name string
		psk  string
		want error
	}{
		{"a reasonable choice", "kitchen-cam-7", nil},
		{"exactly at the WPA floor", "abcd1234", nil},
		{"too short for WPA", "abc123", service.ErrPassphraseLength},
		{"beyond the WPA ceiling", strings.Repeat("a", 64), service.ErrPassphraseLength},
		{"non-ASCII breaks the psk file", "zażółć-gęślą", service.ErrPassphraseCharset},
		{"a trailing space is invisible and unreproducible", "kitchencam ", service.ErrPassphraseSurrounded},
		{"an interior space is fine — it is the line's last field", "kitchen cam 7", nil},
		{"the first thing an attacker tries", "password123", service.ErrPassphraseCommon},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := service.ValidateDevicePassphrase(tc.psk)
			if !errors.Is(err, tc.want) {
				t.Errorf("ValidateDevicePassphrase(%q) = %v, want %v", tc.psk, err, tc.want)
			}
		})
	}
}

// MinPSKEntropy has been on WiFiSettings since the first migration and gated nothing. Now it
// bounds the configured length, which is the only place entropy is decidable.
func TestConfiguredLengthMustClearTheEntropyFloor(t *testing.T) {
	if err := service.ValidateDevicePSKLength(8, 60); !errors.Is(err, service.ErrPassphraseEntropy) {
		t.Errorf("8 characters against a 60-bit floor = %v, want ErrPassphraseEntropy", err)
	}
	if err := service.ValidateDevicePSKLength(16, 60); err != nil {
		t.Errorf("16 characters against a 60-bit floor: %v", err)
	}
}

// A settings row written before the column existed carries zero, which must not become a
// zero-length passphrase.
func TestDevicePSKLengthFallsBack(t *testing.T) {
	if got := service.DevicePSKLength(models.WiFiSettings{}); got != service.DefaultDevicePSKLength {
		t.Errorf("unset length resolved to %d, want %d", got, service.DefaultDevicePSKLength)
	}
	if got := service.DevicePSKLength(models.WiFiSettings{DevicePSKLength: 16}); got != 16 {
		t.Errorf("configured length resolved to %d, want 16", got)
	}
}
