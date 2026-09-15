package auth_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"security-hub/internal/auth"
	"security-hub/internal/models"
	"security-hub/internal/system/mock"
)

func testTOTPManager() *auth.TOTPManager {
	return auth.NewTOTPManager(mock.NewSecretProvider("test-device-key-for-unit-tests"))
}

func enrolledSecret(t *testing.T, m *auth.TOTPManager) (plain, encrypted string) {
	t.Helper()
	e, err := m.Enrol(context.Background(), "operator")
	if err != nil {
		t.Fatalf("Enrol: %v", err)
	}
	return e.Secret, e.EncryptedSecret
}

func codeAt(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	code, err := totp.GenerateCode(secret, at)
	if err != nil {
		t.Fatalf("GenerateCode: %v", err)
	}
	return code
}

// A wrong appliance clock previously read as a wrong code. Both are rejected, but only
// the skew names the fault, and the offset is what points at the unsynchronised clock.
func TestSkewedClockIsReportedAsSkewNotBadCode(t *testing.T) {
	db := authTestDB(t)
	m := testTOTPManager()
	secret, encrypted := enrolledSecret(t, m)

	code := codeAt(t, secret, time.Now().UTC().Add(-45*time.Minute))

	err := m.Verify(context.Background(), db, "user-1", encrypted, code)
	var skew auth.ClockSkewError
	if !errors.As(err, &skew) {
		t.Fatalf("want ClockSkewError, got %v", err)
	}
	if skew.Offset > -44*time.Minute || skew.Offset < -46*time.Minute {
		t.Fatalf("offset %s does not locate the 45m skew", skew.Offset)
	}
}

// The skew probe must not widen the window a code is accepted in.
func TestSkewedCodeStillFailsVerification(t *testing.T) {
	db := authTestDB(t)
	m := testTOTPManager()
	secret, encrypted := enrolledSecret(t, m)

	code := codeAt(t, secret, time.Now().UTC().Add(-45*time.Minute))
	if err := m.Verify(context.Background(), db, "user-1", encrypted, code); err == nil {
		t.Fatal("a code from outside the window was accepted")
	}

	var count int64
	db.Model(&models.TOTPUsage{}).Where("user_id = ?", "user-1").Count(&count)
	if count != 0 {
		t.Fatalf("a rejected code spent a step: %d", count)
	}
}

// A code far outside the probe window is an ordinary bad code, not a clock report.
func TestUnrelatedCodeIsNotReportedAsSkew(t *testing.T) {
	db := authTestDB(t)
	m := testTOTPManager()
	_, encrypted := enrolledSecret(t, m)

	err := m.Verify(context.Background(), db, "user-1", encrypted, "000000")
	var skew auth.ClockSkewError
	if errors.As(err, &skew) {
		t.Fatalf("a bad code was reported as %s of clock skew", skew.Offset)
	}
}

// A secret encrypted under a different device key must name itself, because that fault
// needs re-enrolment rather than a retry.
func TestUndecryptableSecretIsDistinguished(t *testing.T) {
	db := authTestDB(t)
	_, encrypted := enrolledSecret(t, testTOTPManager())

	other := auth.NewTOTPManager(mock.NewSecretProvider("a-different-device-key"))
	err := other.Verify(context.Background(), db, "user-1", encrypted, "123456")
	if !errors.Is(err, auth.ErrTOTPSecret) {
		t.Fatalf("want ErrTOTPSecret, got %v", err)
	}
}

// Verify now returns ErrTOTPStore for a failed usage insert, so a genuine replay must still
// classify as a replay rather than as an unwritable store.
func TestReplayIsClassifiedAsReplayNotStoreFailure(t *testing.T) {
	db := authTestDB(t)
	m := testTOTPManager()
	secret, encrypted := enrolledSecret(t, m)

	code := codeAt(t, secret, time.Now().UTC())
	if err := m.Verify(context.Background(), db, "user-1", encrypted, code); err != nil {
		t.Fatalf("first use: %v", err)
	}
	if err := m.Verify(context.Background(), db, "user-1", encrypted, code); !errors.Is(err, auth.ErrTOTPReplayed) {
		t.Fatalf("want ErrTOTPReplayed, got %v", err)
	}
}
