package mock_test

import (
	"context"
	"testing"

	"security-hub/internal/models"
	"security-hub/internal/system/mock"
)

// TestOUIResolver_LocallyAdministeredShortCircuits pins CLAUDE.md 13.12: a randomised address
// carries no vendor registration, and the resolver must report that without ever querying
// oui_vendors. The nibble set {2,3,6,7,a,b,e,f} is every possible low nibble of a MAC's second hex
// digit that has bit 1 set (models.IsLocallyAdministered) — all eight are exercised so a future
// change to that bit test cannot silently narrow the short-circuit.
func TestOUIResolver_LocallyAdministeredShortCircuits(t *testing.T) {
	db := newTestDB(t)
	resolver := mock.NewOUIResolver(db)

	// Seed a row that would match on prefix alone, to prove the short-circuit skips the query
	// entirely rather than merely happening to find nothing.
	if err := db.Create(&models.OUIVendor{
		Prefix: "021122", PrefixLen: 24, Vendor: "Should Never Match", Registry: models.RegistryMAL,
	}).Error; err != nil {
		t.Fatalf("seed vendor: %v", err)
	}

	nibbles := []byte{'2', '3', '6', '7', 'a', 'b', 'e', 'f'}
	for _, n := range nibbles {
		mac := "0" + string(n) + ":11:22:33:44:55"
		t.Run(mac, func(t *testing.T) {
			vendor, randomized, err := resolver.Lookup(context.Background(), mac)
			if err != nil {
				t.Fatalf("Lookup(%q): unexpected error %v", mac, err)
			}
			if !randomized {
				t.Errorf("Lookup(%q): randomized = false, want true", mac)
			}
			if vendor != "" {
				t.Errorf("Lookup(%q): vendor = %q, want empty for a locally administered address", mac, vendor)
			}
		})
	}
}

// TestOUIResolver_LongestPrefixWins pins the 36 -> 28 -> 24 bit search order (CLAUDE.md 7,
// 13.12). A 36-bit MA-S row is deliberately seeded nested inside a 24-bit MA-L row that shares the
// same leading six hex digits, so matching on prefix alone (ignoring prefix_len) would find either
// row depending on query order and could return the wrong, less specific vendor.
func TestOUIResolver_LongestPrefixWins(t *testing.T) {
	db := newTestDB(t)
	resolver := mock.NewOUIResolver(db)

	if err := db.Create(&models.OUIVendor{
		Prefix: "001122", PrefixLen: 24, Vendor: "Generic Corp", Registry: models.RegistryMAL,
	}).Error; err != nil {
		t.Fatalf("seed MA-L row: %v", err)
	}
	if err := db.Create(&models.OUIVendor{
		Prefix: "001122334", PrefixLen: 36, Vendor: "Specific Corp", Registry: models.RegistryMAS,
	}).Error; err != nil {
		t.Fatalf("seed MA-S row: %v", err)
	}

	vendor, randomized, err := resolver.Lookup(context.Background(), "00:11:22:33:44:55")
	if err != nil {
		t.Fatalf("Lookup: unexpected error %v", err)
	}
	if randomized {
		t.Fatalf("Lookup: randomized = true, want false for a globally unique address")
	}
	if vendor != "Specific Corp" {
		t.Errorf("Lookup: vendor = %q, want %q — the 36-bit MA-S row must beat the 24-bit MA-L row it is nested in",
			vendor, "Specific Corp")
	}
}

// TestOUIResolver_NotFoundIsNotAnError pins that an unregistered prefix is a normal, successful
// miss (CLAUDE.md 7): most addresses on a home network are not in the seeded lab vendor list.
func TestOUIResolver_NotFoundIsNotAnError(t *testing.T) {
	db := newTestDB(t)
	resolver := mock.NewOUIResolver(db)

	// Second hex digit 'c' -> nibble 0xc (1100) has bit 1 clear, so this is not locally
	// administered and does reach the database query.
	vendor, randomized, err := resolver.Lookup(context.Background(), "9c:11:22:33:44:55")
	if err != nil {
		t.Fatalf("Lookup: unexpected error %v", err)
	}
	if randomized {
		t.Errorf("Lookup: randomized = true, want false")
	}
	if vendor != "" {
		t.Errorf("Lookup: vendor = %q, want empty for an unregistered prefix", vendor)
	}
}
