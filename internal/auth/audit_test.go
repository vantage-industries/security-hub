package auth_test

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"security-hub/internal/auth"
	"security-hub/internal/database"
	"security-hub/internal/models"
)

func openAuditDB(t *testing.T, path string) *gorm.DB {
	t.Helper()
	db, err := database.Open(path, logger.Discard)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = database.Close(db) })
	if err := database.Migrate(db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db
}

// TestChainSurvivesReopen is the test that matters (CLAUDE.md 13.9).
//
// Verifying a chain in the same process that wrote it proves very little: the in-memory values are
// whatever the code just computed. The failure this guards against is a hash preimage that is not
// byte-stable through SQLite — a timestamp losing precision, or Details being re-marshalled on the
// way back — which shows up only once the rows have made a real round-trip through storage.
func TestChainSurvivesReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.db")
	ctx := context.Background()

	func() {
		db := openAuditDB(t, path)
		appender := auth.NewAppender()

		for i := 0; i < 100; i++ {
			// Values chosen to exercise the awkward cases: an ampersand and angle brackets, which
			// encoding/json escapes by default; a unicode name; and a nil actor.
			details, err := auth.CanonicalJSON(map[string]any{
				"note":  fmt.Sprintf("device <%d> tagged & filed", i),
				"count": i,
			})
			if err != nil {
				t.Fatalf("canonical json: %v", err)
			}

			var actor *string
			if i%3 != 0 {
				id := fmt.Sprintf("user-%d", i)
				actor = &id
			}

			if _, err := appender.Append(ctx, db, auth.Entry{
				ActorUserID:   actor,
				ActorUsername: "zoë.admin",
				ActorRole:     string(models.RoleAdmin),
				Action:        "device.classify",
				ResourceType:  "device",
				ResourceID:    fmt.Sprintf("dev-%d", i),
				Result:        models.AuditSuccess,
				IPAddress:     "10.0.10.5",
				UserAgent:     "Mozilla/5.0 (X11; Linux) Gecko & friends",
				Details:       details,
			}); err != nil {
				t.Fatalf("append %d: %v", i, err)
			}
		}

		if err := auth.VerifyChain(ctx, db); err != nil {
			t.Fatalf("verify before reopen: %v", err)
		}
		if err := database.Close(db); err != nil {
			t.Fatalf("close: %v", err)
		}
	}()

	// Reopened from disk: every value now comes back through the driver rather than from memory.
	reopened := openAuditDB(t, path)
	if err := auth.VerifyChain(ctx, reopened); err != nil {
		t.Fatalf("verify after reopen — the hash preimage is not byte-stable through SQLite: %v", err)
	}
}

// TestVerifyDetectsTampering covers CLAUDE.md 13.9's second half: editing a row must be detected,
// and the reported ID must be the right one.
func TestVerifyDetectsTampering(t *testing.T) {
	ctx := context.Background()

	appendSome := func(t *testing.T, db *gorm.DB, n int) {
		t.Helper()
		appender := auth.NewAppender()
		for i := 0; i < n; i++ {
			if _, err := appender.Append(ctx, db, auth.Entry{
				Action:       "auth.login",
				ResourceType: "user",
				ResourceID:   fmt.Sprintf("user-%d", i),
				Result:       models.AuditSuccess,
			}); err != nil {
				t.Fatalf("append: %v", err)
			}
		}
	}

	t.Run("edited content", func(t *testing.T) {
		db := openAuditDB(t, filepath.Join(t.TempDir(), "a.db"))
		appendSome(t, db, 10)

		// Bypass the ORM guard rails to simulate someone editing the file directly, which is the
		// threat the chain exists to detect.
		if err := db.Exec("UPDATE audit_logs SET action = ? WHERE id = ?", "auth.logout", 5).Error; err != nil {
			t.Fatalf("tamper: %v", err)
		}

		var broken *auth.ErrChainBroken
		err := auth.VerifyChain(ctx, db)
		if !errors.As(err, &broken) {
			t.Fatalf("got %v, want ErrChainBroken", err)
		}
		if broken.BrokenAtID != 5 {
			t.Errorf("BrokenAtID = %d, want 5", broken.BrokenAtID)
		}
	})

	t.Run("deleted record", func(t *testing.T) {
		db := openAuditDB(t, filepath.Join(t.TempDir(), "b.db"))
		appendSome(t, db, 10)

		if err := db.Exec("DELETE FROM audit_logs WHERE id = ?", 7).Error; err != nil {
			t.Fatalf("tamper: %v", err)
		}

		var broken *auth.ErrChainBroken
		err := auth.VerifyChain(ctx, db)
		if !errors.As(err, &broken) {
			t.Fatalf("got %v, want ErrChainBroken", err)
		}
		// The surviving hashes still chain to each other, so only the ID gap reveals the deletion.
		if broken.BrokenAtID != 8 {
			t.Errorf("BrokenAtID = %d, want 8 (the record after the gap)", broken.BrokenAtID)
		}
	})

	t.Run("rewritten hash", func(t *testing.T) {
		db := openAuditDB(t, filepath.Join(t.TempDir(), "c.db"))
		appendSome(t, db, 10)

		// An attacker who edits a record and recomputes its hash still breaks the *next* record's
		// PrevHash — which is the whole point of chaining.
		var entry models.AuditLog
		if err := db.Take(&entry, 4).Error; err != nil {
			t.Fatalf("load: %v", err)
		}
		entry.Action = "user.delete"
		newHash := auth.ComputeHash(entry)
		if err := db.Exec("UPDATE audit_logs SET action = ?, hash = ? WHERE id = ?",
			entry.Action, newHash, 4).Error; err != nil {
			t.Fatalf("tamper: %v", err)
		}

		var broken *auth.ErrChainBroken
		err := auth.VerifyChain(ctx, db)
		if !errors.As(err, &broken) {
			t.Fatalf("got %v, want ErrChainBroken", err)
		}
		if broken.BrokenAtID != 5 {
			t.Errorf("BrokenAtID = %d, want 5 (the successor whose prev_hash no longer matches)", broken.BrokenAtID)
		}
	})
}

func TestEmptyChainVerifies(t *testing.T) {
	db := openAuditDB(t, filepath.Join(t.TempDir(), "empty.db"))
	if err := auth.VerifyChain(context.Background(), db); err != nil {
		t.Errorf("an empty chain must verify: %v", err)
	}
}

func TestGenesisRecord(t *testing.T) {
	db := openAuditDB(t, filepath.Join(t.TempDir(), "genesis.db"))

	entry, err := auth.NewAppender().Append(context.Background(), db, auth.Entry{
		Action:       "setup.bootstrap",
		ResourceType: "user",
		Result:       models.AuditSuccess,
	})
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	if entry.ID != 1 {
		t.Errorf("first record has ID %d, want 1", entry.ID)
	}
	if entry.PrevHash != models.GenesisPrevHash {
		t.Errorf("PrevHash = %q, want 64 zeros", entry.PrevHash)
	}
	if len(entry.Hash) != 64 {
		t.Errorf("Hash is %d chars, want 64 hex characters", len(entry.Hash))
	}
}

// TestConcurrentAppendsDoNotForkTheChain covers the reason Appender holds a mutex. Two appends
// that read the same predecessor would write two records with the same PrevHash — a fork, which
// fails verification even though nothing was tampered with.
func TestConcurrentAppendsDoNotForkTheChain(t *testing.T) {
	db := openAuditDB(t, filepath.Join(t.TempDir(), "concurrent.db"))
	appender := auth.NewAppender()
	ctx := context.Background()

	const n = 30
	errCh := make(chan error, n)
	for i := 0; i < n; i++ {
		go func(i int) {
			_, err := appender.Append(ctx, db, auth.Entry{
				Action:       "auth.login",
				ResourceType: "user",
				ResourceID:   fmt.Sprintf("u-%d", i),
				Result:       models.AuditSuccess,
			})
			errCh <- err
		}(i)
	}
	for i := 0; i < n; i++ {
		if err := <-errCh; err != nil {
			t.Fatalf("concurrent append: %v", err)
		}
	}

	if err := auth.VerifyChain(ctx, db); err != nil {
		t.Fatalf("chain forked under concurrent appends: %v", err)
	}
}

// TestCanonicalJSONIsStable pins the two encoder settings the hash depends on.
func TestCanonicalJSONIsStable(t *testing.T) {
	// HTML escaping off: '&' and angle brackets must survive verbatim, or the same logical
	// payload would hash two ways depending on how it was encoded.
	got, err := auth.CanonicalJSON(map[string]any{"ua": "Gecko & <friends>"})
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}
	// encoding/json escapes these three as \\u0026, \\u003c and \\u003e by default. Their presence
	// would mean the same logical payload hashes two different ways depending on which encoder
	// produced it, which is exactly what breaks verification after a round-trip.
	for _, escaped := range []string{`\u0026`, `\u003c`, `\u003e`} {
		if strings.Contains(got, escaped) {
			t.Errorf("HTML escaping is enabled (found %s): %q", escaped, got)
		}
	}
	if !strings.Contains(got, "Gecko & <friends>") {
		t.Errorf("the payload was not preserved verbatim: %q", got)
	}
	if strings.HasSuffix(got, "\n") {
		t.Errorf("trailing newline was not trimmed: %q", got)
	}

	// Repeated marshalling of the same value is byte-identical, including map key order.
	value := map[string]any{"zulu": 1, "alpha": 2, "mike": 3}
	first, _ := auth.CanonicalJSON(value)
	for i := 0; i < 50; i++ {
		again, _ := auth.CanonicalJSON(value)
		if again != first {
			t.Fatalf("unstable encoding: %q then %q", first, again)
		}
	}
}

// TestDiffRedactsUnknownFields is CLAUDE.md 13.14 at the unit level: a field that is not on the
// allow-list must not reach Details, even when the caller passes it in.
func TestDiffRedactsUnknownFields(t *testing.T) {
	before := map[string]any{
		"display_name":  "Old Camera",
		"password_hash": "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA",
		"psk":           "super-secret-preshared-key",
		"totp_secret":   "JBSWY3DPEHPK3PXP",
	}
	after := map[string]any{
		"display_name":  "Hallway Camera",
		"password_hash": "$argon2id$v=19$m=19456,t=2,p=1$bmV3$bmV3aGFzaA",
		"psk":           "a-different-secret",
		"totp_secret":   "NEWSECRETVALUE00",
	}

	details, err := auth.Diff("device", before, after)
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}

	if !strings.Contains(details, "Hallway Camera") {
		t.Errorf("the allowed field is missing from the diff: %s", details)
	}
	for _, secret := range []string{"argon2id", "super-secret-preshared-key", "JBSWY3DPEHPK3PXP",
		"password_hash", "psk", "totp_secret"} {
		if strings.Contains(details, secret) {
			t.Errorf("credential material %q leaked into audit details: %s", secret, details)
		}
	}
}

func TestDiffSkipsUnchangedFields(t *testing.T) {
	same := map[string]any{"display_name": "Camera", "notes": "hallway"}
	details, err := auth.Diff("device", same, same)
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	if details != "{}" {
		t.Errorf("an unchanged record produced a diff: %s", details)
	}
}

func TestDiffUnknownResourceTypeLogsNothing(t *testing.T) {
	details, err := auth.Diff("not_a_resource", map[string]any{"secret": "value"}, map[string]any{"secret": "other"})
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	if details != "{}" {
		t.Errorf("an undeclared resource type must log nothing, got %s", details)
	}
}

// TestDeniedDetailsNamesPermission backs CLAUDE.md 13.6, which requires the required permission to
// appear in the authz.denied entry.
func TestDeniedDetailsNamesPermission(t *testing.T) {
	details, err := auth.DeniedDetails(auth.PermDeviceClassify, "POST", "/api/v1/devices/:id/classify")
	if err != nil {
		t.Fatalf("DeniedDetails: %v", err)
	}
	if !strings.Contains(details, "device:classify") {
		t.Errorf("the required permission is missing: %s", details)
	}
}

func TestAppendRejectsInvalidEntries(t *testing.T) {
	db := openAuditDB(t, filepath.Join(t.TempDir(), "invalid.db"))
	appender := auth.NewAppender()
	ctx := context.Background()

	if _, err := appender.Append(ctx, db, auth.Entry{Result: models.AuditSuccess}); err == nil {
		t.Error("an entry with no Action must be rejected")
	}
	if _, err := appender.Append(ctx, db, auth.Entry{Action: "a.b", Result: models.AuditResult("nope")}); err == nil {
		t.Error("an entry with an invalid Result must be rejected")
	}
}

// TestAppendJoinsCallerTransaction confirms an audit write composes with the reclassification
// transaction (CLAUDE.md 8) rather than deadlocking against it on the single connection.
func TestAppendJoinsCallerTransaction(t *testing.T) {
	db := openAuditDB(t, filepath.Join(t.TempDir(), "tx.db"))
	appender := auth.NewAppender()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- database.Tx(ctx, db, func(txCtx context.Context, tx *gorm.DB) error {
			_, err := appender.Append(txCtx, tx, auth.Entry{
				Action:       "device.classify",
				ResourceType: "device",
				Result:       models.AuditSuccess,
			})
			return err
		})
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("append inside a transaction: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("append deadlocked inside the caller's transaction (DECISIONS.md A38)")
	}
}

// TestAppendRollsBackWithCallerTransaction confirms an audit entry is not left behind when the
// operation it records is rolled back.
func TestAppendRollsBackWithCallerTransaction(t *testing.T) {
	db := openAuditDB(t, filepath.Join(t.TempDir(), "rollback.db"))
	appender := auth.NewAppender()
	sentinel := errors.New("operation failed")

	err := database.Tx(context.Background(), db, func(txCtx context.Context, tx *gorm.DB) error {
		if _, err := appender.Append(txCtx, tx, auth.Entry{
			Action:       "firewall.apply",
			ResourceType: "firewall_rule",
			Result:       models.AuditSuccess,
		}); err != nil {
			return err
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("got %v, want the sentinel", err)
	}

	var count int64
	db.Model(&models.AuditLog{}).Count(&count)
	if count != 0 {
		t.Errorf("a rolled-back operation left %d audit entries behind", count)
	}
}
