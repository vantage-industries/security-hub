package auth_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"security-hub/internal/auth"
	"security-hub/internal/database"
	"security-hub/internal/models"
	"security-hub/internal/system/mock"
)

func testSessionManager() *auth.SessionManager {
	return auth.NewSessionManager(mock.NewSecretProvider("test-device-key-for-unit-tests"), 30, 12)
}

func authTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := database.Open(filepath.Join(t.TempDir(), "auth.db"), logger.Discard)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = database.Close(db) })
	if err := database.Migrate(db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db
}

// TestIssueStoresOnlyHashes is the storage discipline from CLAUDE.md 6.2: the live token must not
// be recoverable from the database.
func TestIssueStoresOnlyHashes(t *testing.T) {
	m := testSessionManager()

	issued, err := m.Issue(context.Background(), "user-1", "10.0.10.5", "curl/8")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	if issued.Token == "" || issued.CSRFToken == "" {
		t.Fatal("Issue returned an empty credential")
	}
	if issued.Session.TokenHash == issued.Token {
		t.Error("the session token itself was stored, not its hash")
	}
	if issued.Session.CSRFTokenHash == issued.CSRFToken {
		t.Error("the CSRF token itself was stored, not its hash")
	}
	if strings.Contains(issued.Session.TokenHash, issued.Token) {
		t.Error("the stored hash contains the token")
	}
	if issued.Session.TokenHash != auth.HashToken(issued.Token) {
		t.Error("stored hash does not match HashToken of the issued token")
	}
	if issued.Session.ID == "" {
		t.Error("session ID was not assigned; CSRF derivation depends on it")
	}
}

// TestTokensAreUnique guards against a broken randomness path silently producing repeats.
func TestTokensAreUnique(t *testing.T) {
	m := testSessionManager()
	seen := make(map[string]bool)

	for i := 0; i < 200; i++ {
		issued, err := m.Issue(context.Background(), "user-1", "", "")
		if err != nil {
			t.Fatalf("Issue: %v", err)
		}
		if seen[issued.Token] {
			t.Fatal("Issue produced a duplicate session token")
		}
		seen[issued.Token] = true
	}
}

// TestCSRFTokenIsSessionBound is the property DECISIONS.md A30 exists for, and the one Echo's
// built-in CSRF middleware does not provide. A test that only checks "missing header is rejected"
// would pass against a completely unbound implementation.
func TestCSRFTokenIsSessionBound(t *testing.T) {
	m := testSessionManager()
	ctx := context.Background()

	a, err := m.Issue(ctx, "user-a", "", "")
	if err != nil {
		t.Fatalf("issue a: %v", err)
	}
	b, err := m.Issue(ctx, "user-b", "", "")
	if err != nil {
		t.Fatalf("issue b: %v", err)
	}

	if err := m.VerifyCSRFToken(ctx, a.Session, a.CSRFToken); err != nil {
		t.Errorf("session A's own token was rejected: %v", err)
	}
	if err := m.VerifyCSRFToken(ctx, b.Session, a.CSRFToken); err == nil {
		t.Error("session A's CSRF token validated against session B — the token is not bound to " +
			"its session (DECISIONS.md A30)")
	}
	if err := m.VerifyCSRFToken(ctx, a.Session, ""); err == nil {
		t.Error("an empty CSRF token was accepted")
	}
	if err := m.VerifyCSRFToken(ctx, a.Session, a.CSRFToken+"x"); err == nil {
		t.Error("a tampered CSRF token was accepted")
	}
}

// TestCSRFTokenIsDerivableNotStored: the same session must reproduce the same token, which is what
// lets GET /auth/session return it despite only a hash being stored (DECISIONS.md A14).
func TestCSRFTokenIsDerivableNotStored(t *testing.T) {
	m := testSessionManager()
	ctx := context.Background()

	issued, err := m.Issue(ctx, "user-1", "", "")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	again, err := m.DeriveCSRFToken(ctx, issued.Session.ID, issued.Session.CSRFEpoch)
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	if again != issued.CSRFToken {
		t.Error("deriving the CSRF token a second time produced a different value; " +
			"GET /auth/session could not return it")
	}
}

// TestRotateInvalidatesPreviousCredentials covers CLAUDE.md 6.2's rotation on privilege change. A
// token captured before the change must not work after it.
func TestRotateInvalidatesPreviousCredentials(t *testing.T) {
	m := testSessionManager()
	ctx := context.Background()

	issued, err := m.Issue(ctx, "user-1", "", "")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	oldToken, oldCSRF, oldEpoch := issued.Token, issued.CSRFToken, issued.Session.CSRFEpoch
	session := issued.Session

	newToken, newCSRF, err := m.Rotate(ctx, &session)
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}

	if newToken == oldToken {
		t.Error("rotation reused the session token")
	}
	if newCSRF == oldCSRF {
		t.Error("rotation reused the CSRF token")
	}
	if session.CSRFEpoch != oldEpoch+1 {
		t.Errorf("CSRFEpoch = %d, want %d", session.CSRFEpoch, oldEpoch+1)
	}
	if session.TokenHash != auth.HashToken(newToken) {
		t.Error("stored hash does not match the rotated token")
	}
	// The pre-rotation CSRF token must now be refused, or rotation bought nothing.
	if err := m.VerifyCSRFToken(ctx, session, oldCSRF); err == nil {
		t.Error("the pre-rotation CSRF token still validates")
	}
	// The session identity is deliberately stable, so the audit trail stays continuous.
	if session.ID != issued.Session.ID {
		t.Error("rotation changed the session ID; the audit trail would break")
	}
}

// TestValidateEnforcesBothTimeouts. Idle slides, absolute does not — a session kept busy forever
// must still end (CLAUDE.md 6.2).
func TestValidateEnforcesBothTimeouts(t *testing.T) {
	m := testSessionManager()
	now := time.Now().UTC()

	base := models.Session{
		IdleExpiresAt:     now.Add(30 * time.Minute),
		AbsoluteExpiresAt: now.Add(12 * time.Hour),
	}

	t.Run("valid session slides its idle window", func(t *testing.T) {
		// Ten minutes into the session, not at the instant of issue: validating at t0 returns the
		// same deadline it started with, so the slide would be indistinguishable from a no-op.
		later := now.Add(10 * time.Minute)
		next, err := m.Validate(base, later)
		if err != nil {
			t.Fatalf("Validate: %v", err)
		}
		if !next.After(base.IdleExpiresAt) {
			t.Errorf("idle deadline stayed at %v after activity at %v; the window is not sliding",
				next, later)
		}
		if want := later.Add(30 * time.Minute); !next.Equal(want) {
			t.Errorf("idle deadline = %v, want %v (activity time plus the idle window)", next, want)
		}
	})

	t.Run("idle expiry is refused", func(t *testing.T) {
		expired := base
		expired.IdleExpiresAt = now.Add(-time.Second)
		if _, err := m.Validate(expired, now); err != auth.ErrSessionExpired {
			t.Errorf("got %v, want ErrSessionExpired", err)
		}
	})

	t.Run("absolute expiry is refused even when recently active", func(t *testing.T) {
		expired := base
		expired.AbsoluteExpiresAt = now.Add(-time.Second)
		if _, err := m.Validate(expired, now); err != auth.ErrSessionExpired {
			t.Errorf("got %v, want ErrSessionExpired", err)
		}
	})

	t.Run("revocation is refused", func(t *testing.T) {
		revoked := base
		revoked.RevokedAt = &now
		if _, err := m.Validate(revoked, now); err != auth.ErrSessionRevoked {
			t.Errorf("got %v, want ErrSessionRevoked", err)
		}
	})

	t.Run("the sliding window never exceeds the absolute deadline", func(t *testing.T) {
		nearEnd := base
		nearEnd.AbsoluteExpiresAt = now.Add(5 * time.Minute) // sooner than the 30-minute idle window
		next, err := m.Validate(nearEnd, now)
		if err != nil {
			t.Fatalf("Validate: %v", err)
		}
		if next.After(nearEnd.AbsoluteExpiresAt) {
			t.Errorf("idle deadline %v was pushed past the absolute deadline %v",
				next, nearEnd.AbsoluteExpiresAt)
		}
	})
}

// TestPasswordPolicy covers CLAUDE.md 6.2: length beats character classes, and the common list
// catches what length alone does not.
func TestPasswordPolicy(t *testing.T) {
	const (
		min = 12
		max = 256
	)

	t.Run("accepts a long passphrase with no special characters", func(t *testing.T) {
		if err := auth.ValidatePassword("correct horse battery staple", min, max); err != nil {
			t.Errorf("a strong passphrase was rejected: %v", err)
		}
	})

	t.Run("rejects short passwords", func(t *testing.T) {
		if err := auth.ValidatePassword("Sh0rt!", min, max); err == nil {
			t.Error("an 6-character password was accepted")
		}
	})

	t.Run("rejects over-long passwords to bound hashing cost", func(t *testing.T) {
		if err := auth.ValidatePassword(strings.Repeat("a", max+1), min, max); err == nil {
			t.Error("an over-length password was accepted; hashing cost is unbounded")
		}
	})

	t.Run("rejects common passwords regardless of case", func(t *testing.T) {
		for _, pw := range []string{"password123", "PASSWORD123", "Password123", "welcome123"} {
			if err := auth.ValidatePassword(pw, min, max); err == nil {
				t.Errorf("%q was accepted despite being on the common list", pw)
			}
		}
	})

	t.Run("counts characters not bytes", func(t *testing.T) {
		// Twelve multi-byte runes: 12 characters, well over 12 bytes.
		if err := auth.ValidatePassword("ąćęłńóśźżąćę", min, max); err != nil {
			t.Errorf("a 12-rune password was rejected, so length is being counted in bytes: %v", err)
		}
		// Eleven runes must still fail.
		if err := auth.ValidatePassword("ąćęłńóśźżąć", min, max); err == nil {
			t.Error("an 11-rune password was accepted")
		}
	})
}

// TestTOTPRejectsReplayWithinTheWindow is CLAUDE.md 6.2's replay requirement and part of 13.7.
func TestTOTPRejectsReplayWithinTheWindow(t *testing.T) {
	db := authTestDB(t)
	ctx := context.Background()
	m := auth.NewTOTPManager(mock.NewSecretProvider("test-device-key-for-unit-tests"))

	enrolment, err := m.Enrol(ctx, "owner")
	if err != nil {
		t.Fatalf("Enrol: %v", err)
	}

	code, err := currentTOTPCode(enrolment.Secret)
	if err != nil {
		t.Fatalf("generate code: %v", err)
	}

	if err := m.Verify(ctx, db, "user-1", enrolment.EncryptedSecret, code); err != nil {
		t.Fatalf("first use of a live code was rejected: %v", err)
	}
	if err := m.Verify(ctx, db, "user-1", enrolment.EncryptedSecret, code); err == nil {
		t.Fatal("the same code was accepted twice inside its window (CLAUDE.md 6.2)")
	}

	// A different user must be unaffected: the replay record is per user, not global.
	if err := m.Verify(ctx, db, "user-2", enrolment.EncryptedSecret, code); err != nil {
		t.Errorf("another user's first use of the same step was rejected: %v", err)
	}
}

// TestTOTPSecretIsEncryptedAtRest. The secret is the one credential stored reversibly, so the
// stored form must at least not be the plaintext (CLAUDE.md 14).
func TestTOTPSecretIsEncryptedAtRest(t *testing.T) {
	ctx := context.Background()
	m := auth.NewTOTPManager(mock.NewSecretProvider("test-device-key-for-unit-tests"))

	enrolment, err := m.Enrol(ctx, "owner")
	if err != nil {
		t.Fatalf("Enrol: %v", err)
	}
	if strings.Contains(enrolment.EncryptedSecret, enrolment.Secret) {
		t.Fatal("the stored TOTP secret contains its plaintext")
	}

	decrypted, err := m.Decrypt(ctx, enrolment.EncryptedSecret)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if decrypted != enrolment.Secret {
		t.Errorf("round-trip mismatch: %q != %q", decrypted, enrolment.Secret)
	}

	// GCM authenticates, so a tampered ciphertext must fail rather than decrypt to garbage.
	tampered := enrolment.EncryptedSecret[:len(enrolment.EncryptedSecret)-2] + "AA"
	if _, err := m.Decrypt(ctx, tampered); err == nil {
		t.Error("a tampered ciphertext decrypted successfully")
	}
}

// TestRecoveryCodesAreSingleUse is the rest of CLAUDE.md 13.7.
func TestRecoveryCodesAreSingleUse(t *testing.T) {
	db := authTestDB(t)

	plain, records, err := auth.GenerateRecoveryCodes("user-1")
	if err != nil {
		t.Fatalf("GenerateRecoveryCodes: %v", err)
	}
	if len(plain) != auth.RecoveryCodeCount {
		t.Fatalf("issued %d codes, want %d", len(plain), auth.RecoveryCodeCount)
	}
	for i := range records {
		if err := db.Create(&records[i]).Error; err != nil {
			t.Fatalf("store code %d: %v", i, err)
		}
		if strings.Contains(records[i].CodeHash, plain[i]) {
			t.Fatalf("recovery code %d was stored in recoverable form", i)
		}
	}

	if err := auth.ConsumeRecoveryCode(db, "user-1", plain[0]); err != nil {
		t.Fatalf("first use of a recovery code failed: %v", err)
	}
	if err := auth.ConsumeRecoveryCode(db, "user-1", plain[0]); err == nil {
		t.Error("a recovery code was accepted twice")
	}

	// The remaining codes must still work.
	if err := auth.ConsumeRecoveryCode(db, "user-1", plain[1]); err != nil {
		t.Errorf("an unused recovery code was rejected: %v", err)
	}
	// A code belonging to nobody must not authenticate.
	if err := auth.ConsumeRecoveryCode(db, "user-1", "not-a-real-code"); err == nil {
		t.Error("an invalid recovery code was accepted")
	}
}

// currentTOTPCode produces a code for the current step, the way an authenticator app would.
func currentTOTPCode(secret string) (string, error) {
	return totp.GenerateCodeCustom(secret, time.Now().UTC(), totp.ValidateOpts{
		Period:    30,
		Skew:      0,
		Digits:    otp.DigitsSix,
		Algorithm: otp.AlgorithmSHA1,
	})
}
