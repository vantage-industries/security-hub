package auth_test

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/crypto/argon2"

	"security-hub/internal/auth"
)

func TestHashAndVerify(t *testing.T) {
	const password = "correct horse battery staple"

	encoded, err := auth.HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}

	if err := auth.VerifyPassword(password, encoded); err != nil {
		t.Errorf("verifying the correct password: %v", err)
	}
	if err := auth.VerifyPassword("wrong password entirely", encoded); !errors.Is(err, auth.ErrMismatchedPassword) {
		t.Errorf("wrong password: got %v, want ErrMismatchedPassword", err)
	}
}

// TestHashFormat pins the PHC layout from CLAUDE.md 6.2. The base64 variant is part of the
// contract: a hash written with padding would not verify against a parser expecting none.
func TestHashFormat(t *testing.T) {
	encoded, err := auth.HashPassword("a sufficiently long password")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}

	if !strings.HasPrefix(encoded, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Errorf("unexpected PHC prefix: %q", encoded)
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 {
		t.Fatalf("expected 6 PHC segments, got %d: %q", len(parts), encoded)
	}
	for _, seg := range parts[4:] {
		if strings.Contains(seg, "=") {
			t.Errorf("segment %q is padded; RawStdEncoding is unpadded", seg)
		}
	}
}

// TestSaltIsRandom guards against a fixed or derived salt, which would make the hashes
// rainbow-tableable across the whole install base.
func TestSaltIsRandom(t *testing.T) {
	const password = "the same password twice"

	first, err := auth.HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	second, err := auth.HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}

	if first == second {
		t.Fatal("hashing the same password twice produced identical output — the salt is not random")
	}
	// Both must still verify: differing output is the salt, not a broken derivation.
	if err := auth.VerifyPassword(password, first); err != nil {
		t.Errorf("first hash does not verify: %v", err)
	}
	if err := auth.VerifyPassword(password, second); err != nil {
		t.Errorf("second hash does not verify: %v", err)
	}
}

// TestVerifyRejectsHostileHashes is the DECISIONS.md A39 bound check. A PHC string is data read
// back from the database; the memory parameter is an allocation instruction. A row edited to
// m=4194304 would have the next login try to allocate 4 GiB — an out-of-memory DoS. These must be
// rejected at parse time, before any derivation runs.
func TestVerifyRejectsHostileHashes(t *testing.T) {
	tests := []struct {
		name    string
		encoded string
	}{
		{"absurd memory cost", "$argon2id$v=19$m=4194304,t=2,p=1$c2FsdHNhbHRzYWx0c2Fs$aGFzaGhhc2hoYXNoaGFzaA"},
		{"absurd iterations", "$argon2id$v=19$m=19456,t=99999,p=1$c2FsdHNhbHRzYWx0c2Fs$aGFzaGhhc2hoYXNoaGFzaA"},
		{"absurd parallelism", "$argon2id$v=19$m=19456,t=2,p=255$c2FsdHNhbHRzYWx0c2Fs$aGFzaGhhc2hoYXNoaGFzaA"},
		{"zero memory", "$argon2id$v=19$m=0,t=2,p=1$c2FsdHNhbHRzYWx0c2Fs$aGFzaGhhc2hoYXNoaGFzaA"},
		{"zero iterations", "$argon2id$v=19$m=19456,t=0,p=1$c2FsdHNhbHRzYWx0c2Fs$aGFzaGhhc2hoYXNoaGFzaA"},
		{"zero parallelism", "$argon2id$v=19$m=19456,t=2,p=0$c2FsdHNhbHRzYWx0c2Fs$aGFzaGhhc2hoYXNoaGFzaA"},

		{"empty", ""},
		{"not a PHC string", "hunter2"},
		{"too few segments", "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA"},
		{"too many segments", "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA$extra"},
		{"wrong algorithm argon2i", "$argon2i$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2Fs$aGFzaGhhc2hoYXNoaGFzaA"},
		{"wrong algorithm bcrypt", "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"},
		{"wrong version", "$argon2id$v=16$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2Fs$aGFzaGhhc2hoYXNoaGFzaA"},
		{"unknown parameter", "$argon2id$v=19$m=19456,t=2,x=1$c2FsdHNhbHRzYWx0c2Fs$aGFzaGhhc2hoYXNoaGFzaA"},
		{"missing parameter", "$argon2id$v=19$m=19456,t=2$c2FsdHNhbHRzYWx0c2Fs$aGFzaGhhc2hoYXNoaGFzaA"},
		{"non-numeric parameter", "$argon2id$v=19$m=lots,t=2,p=1$c2FsdHNhbHRzYWx0c2Fs$aGFzaGhhc2hoYXNoaGFzaA"},
		{"bad base64 salt", "$argon2id$v=19$m=19456,t=2,p=1$!!!not-base64!!!$aGFzaGhhc2hoYXNoaGFzaA"},
		{"bad base64 hash", "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2Fs$!!!not-base64!!!"},
		{"empty salt", "$argon2id$v=19$m=19456,t=2,p=1$$aGFzaGhhc2hoYXNoaGFzaA"},
		{"empty hash", "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2Fs$"},
		{"padded base64", "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2Fs=$aGFzaGhhc2hoYXNoaGFzaA=="},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := auth.VerifyPassword("any password", tc.encoded)
			if !errors.Is(err, auth.ErrInvalidHash) {
				t.Errorf("VerifyPassword(%q) = %v, want ErrInvalidHash", tc.encoded, err)
			}
		})
	}
}

// TestVerifyHonoursStoredParameters confirms a hash written with different-but-legal parameters
// still verifies. Without this property, raising the cost constants would lock out every existing
// account — so the hash is built here with deliberately non-default parameters rather than by
// rewriting a current one, which would not exercise the path at all.
func TestVerifyHonoursStoredParameters(t *testing.T) {
	const password = "legacy password value"

	// Legacy parameters: lower memory and a single pass, as an older release might have written.
	const (
		legacyMemory      = 8 * 1024
		legacyIterations  = 1
		legacyParallelism = 1
		legacyKeyLen      = 32
	)
	salt := []byte("sixteen-byte-slt")
	key := argon2.IDKey([]byte(password), salt, legacyIterations, legacyMemory, legacyParallelism, legacyKeyLen)

	encoded := fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, legacyMemory, legacyIterations, legacyParallelism,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	)

	if err := auth.VerifyPassword(password, encoded); err != nil {
		t.Errorf("a hash written with legacy parameters must still verify: %v", err)
	}
	if err := auth.VerifyPassword("the wrong password", encoded); !errors.Is(err, auth.ErrMismatchedPassword) {
		t.Errorf("wrong password against a legacy hash: got %v, want ErrMismatchedPassword", err)
	}
	// ...and it must be flagged for transparent upgrade on the next successful login.
	if !auth.NeedsRehash(encoded) {
		t.Error("a legacy-parameter hash must be reported as needing a rehash")
	}
}

func TestNeedsRehash(t *testing.T) {
	current, err := auth.HashPassword("a current password")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if auth.NeedsRehash(current) {
		t.Error("a freshly written hash must not need a rehash")
	}

	// A hash below the current cost should be upgraded on next login (CLAUDE.md 6.2).
	weak := strings.Replace(current, "m=19456,t=2,p=1", "m=8192,t=1,p=1", 1)
	if !auth.NeedsRehash(weak) {
		t.Error("a hash weaker than the current parameters must need a rehash")
	}

	// An unparseable hash must be replaced, not trusted.
	if !auth.NeedsRehash("garbage") {
		t.Error("an unparseable hash must need a rehash")
	}
}

// TestVerifyDummyPassword pins the username-enumeration defence from DECISIONS.md A39. The "no
// such user" path must burn the same work as a real verification, so the two cannot be told apart
// by timing regardless of the response body.
func TestVerifyDummyPassword(t *testing.T) {
	// The contract is that it runs a full verification and never panics or reports success.
	auth.VerifyDummyPassword("anything at all")
	auth.VerifyDummyPassword("")
}

func BenchmarkHashPassword(b *testing.B) {
	// Sanity check on the cost for a Raspberry Pi: this should be tens of milliseconds, not
	// seconds. A login is one of these, and the rate limiter assumes it is cheap enough to be
	// unremarkable but expensive enough to matter.
	for i := 0; i < b.N; i++ {
		if _, err := auth.HashPassword("benchmark password"); err != nil {
			b.Fatal(err)
		}
	}
}
