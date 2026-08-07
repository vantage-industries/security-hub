package database_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"security-hub/internal/database"
	"security-hub/internal/models"
)

// This file is the gate for the whole build: everything downstream assumes the schema parses and
// behaves. Each test corresponds to a defect recorded here that would otherwise surface
// as a startup crash or, worse, as a silent data fault on the second write.

func newTestDB(t *testing.T) *gorm.DB {
	t.Helper()

	// A file-backed database, not :memory:. The pragmas under test — foreign_keys in particular —
	// and the WAL journal mode only behave realistically against a real file.
	path := filepath.Join(t.TempDir(), "test.db")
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

// TestMigrateAllModels is the broadest assertion available: every model in models.All() parses
// and its table is created. A recorded defect is the reason this is not trivially true — a relation
// whose foreign key GORM cannot guess fails schema parsing outright, and the server never starts.
func TestMigrateAllModels(t *testing.T) {
	db := newTestDB(t)

	for _, model := range models.All() {
		if !db.Migrator().HasTable(model) {
			t.Errorf("table for %T was not created", model)
		}
	}
}

// TestPolicyProfileRulesRelation pins a recorded defect. PolicyRule names its foreign key ProfileID,
// but GORM guesses PolicyProfileID from the owning type. Without an explicit foreignKey tag,
// AutoMigrate returns an error and the process dies at startup.
func TestPolicyProfileRulesRelation(t *testing.T) {
	db := newTestDB(t)

	profile := models.PolicyProfile{
		Name:      "iot_strict",
		IsBuiltin: true,
		Rules: []models.PolicyRule{
			{Priority: 10, Direction: models.DirectionEgress, DstZone: "internet", Action: models.ActionDrop},
			{Priority: 20, Direction: models.DirectionInterVLAN, DstZone: "any", Action: models.ActionDrop},
		},
	}
	if err := db.Create(&profile).Error; err != nil {
		t.Fatalf("create profile with rules: %v", err)
	}

	var loaded models.PolicyProfile
	if err := db.Preload("Rules").First(&loaded, profile.ID).Error; err != nil {
		t.Fatalf("preload rules: %v", err)
	}
	if len(loaded.Rules) != 2 {
		t.Fatalf("expected 2 rules through the association, got %d", len(loaded.Rules))
	}
	for _, r := range loaded.Rules {
		if r.ProfileID != profile.ID {
			t.Errorf("rule %d has ProfileID %d, want %d", r.ID, r.ProfileID, profile.ID)
		}
	}
}

// TestUUIDPrimaryKeysAreGenerated pins the defect most likely to reach production
// unnoticed: a string primary key skips GORM's auto-increment path, so without a BeforeCreate hook
// nothing assigns a value. The *first* insert succeeds with id = ” — only the second collides.
// Creating two of each is therefore the whole point of this test.
func TestUUIDPrimaryKeysAreGenerated(t *testing.T) {
	db := newTestDB(t)
	seedVLAN(t, db, models.VLANTrusted)

	t.Run("device", func(t *testing.T) {
		first := newDevice(models.VLANTrusted)
		second := newDevice(models.VLANTrusted)
		assertDistinctIDs(t, db, &first, &second, func() (string, string) { return first.ID, second.ID })
	})

	t.Run("user", func(t *testing.T) {
		first := newUser("alice")
		second := newUser("bob")
		assertDistinctIDs(t, db, &first, &second, func() (string, string) { return first.ID, second.ID })
	})

	t.Run("session", func(t *testing.T) {
		user := newUser("carol")
		if err := db.Create(&user).Error; err != nil {
			t.Fatalf("create user: %v", err)
		}
		first := newSession(user.ID, "hash-1")
		second := newSession(user.ID, "hash-2")
		assertDistinctIDs(t, db, &first, &second, func() (string, string) { return first.ID, second.ID })
	})
}

func assertDistinctIDs(t *testing.T, db *gorm.DB, first, second any, ids func() (string, string)) {
	t.Helper()

	if err := db.Create(first).Error; err != nil {
		t.Fatalf("create first: %v", err)
	}
	if err := db.Create(second).Error; err != nil {
		t.Fatalf("create second (this is where a missing UUID hook surfaces): %v", err)
	}

	a, b := ids()
	if a == "" || b == "" {
		t.Fatalf("primary key was not generated: first=%q second=%q", a, b)
	}
	if a == b {
		t.Fatalf("both rows share primary key %q", a)
	}
}

// TestForeignKeysEnforced pins the consequence of the relation defect and the foreign_keys(1) pragma
// . Without the pragma this insert would quietly succeed and the constraint
// would be decorative.
func TestForeignKeysEnforced(t *testing.T) {
	db := newTestDB(t)

	orphan := newDevice(4242) // no such VLAN
	err := db.Create(&orphan).Error
	if err == nil {
		t.Fatal("expected a foreign-key violation for a device in a nonexistent VLAN, got nil — " +
			"foreign_keys(1) is not in effect")
	}
}

// TestSoftDeletedDeviceKeepsUniquePSKID pins a recorded defect: PSKID is a pointer so that revoking
// it leaves NULL, and SQLite treats NULLs as distinct in a unique index. A not-null "" would let
// the first revoked device through and collide on the second.
func TestSoftDeletedDeviceKeepsUniquePSKID(t *testing.T) {
	db := newTestDB(t)
	seedVLAN(t, db, models.VLANQuarantine)

	for i := 0; i < 3; i++ {
		d := newDevice(models.VLANQuarantine)
		d.PSKID = nil // revoked
		if err := db.Create(&d).Error; err != nil {
			t.Fatalf("device %d with NULL PSKID: %v — a non-pointer PSKID would collide here", i, err)
		}
	}
}

// TestAuditLogIsAppendOnly pins the ORM-level guard rails on the append-only log. They are not the real
// guarantee — that is the absence of any update path, and eventually SQLite triggers — but a
// refactor that starts calling Save on an audit row should fail loudly.
func TestAuditLogIsAppendOnly(t *testing.T) {
	db := newTestDB(t)

	entry := models.AuditLog{
		ID:        1,
		Timestamp: time.Now().UTC(),
		Action:    "setup.bootstrap",
		Result:    models.AuditSuccess,
		PrevHash:  models.GenesisPrevHash,
		Hash:      "deadbeef",
	}
	if err := db.Create(&entry).Error; err != nil {
		t.Fatalf("append audit entry: %v", err)
	}

	entry.Action = "tampered"
	if err := db.Save(&entry).Error; !errors.Is(err, models.ErrAuditImmutable) {
		t.Errorf("update: got %v, want ErrAuditImmutable", err)
	}
	if err := db.Delete(&models.AuditLog{}, entry.ID).Error; !errors.Is(err, models.ErrAuditImmutable) {
		t.Errorf("delete: got %v, want ErrAuditImmutable", err)
	}
}

// TestTxJoinsExistingTransaction pins a recorded defect. With SetMaxOpenConns(1), a helper that
// unconditionally opened its own transaction would block forever on the connection pool rather
// than return an error — so this test runs under a deadline and treats a hang as the failure it is.
func TestTxJoinsExistingTransaction(t *testing.T) {
	db := newTestDB(t)
	seedVLAN(t, db, models.VLANIoT)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- database.Tx(ctx, db, func(txCtx context.Context, tx *gorm.DB) error {
			// A nested Tx on the transaction handle must join, not open a second connection.
			return database.Tx(txCtx, tx, func(_ context.Context, inner *gorm.DB) error {
				d := newDevice(models.VLANIoT)
				return inner.Create(&d).Error
			})
		})
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("nested Tx: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("nested Tx deadlocked on the single connection — Tx is not joining the caller's " +
			"transaction")
	}

	var count int64
	db.Model(&models.Device{}).Count(&count)
	if count != 1 {
		t.Errorf("expected the nested transaction to commit 1 device, got %d", count)
	}
}

// TestTxRollsBackOnError confirms the whole unit is atomic, which is what the
// reclassification flow depends on.
func TestTxRollsBackOnError(t *testing.T) {
	db := newTestDB(t)
	seedVLAN(t, db, models.VLANCam)

	sentinel := errors.New("boom")
	err := database.Tx(context.Background(), db, func(_ context.Context, tx *gorm.DB) error {
		d := newDevice(models.VLANCam)
		if err := tx.Create(&d).Error; err != nil {
			return err
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("got %v, want the sentinel error", err)
	}

	var count int64
	db.Model(&models.Device{}).Count(&count)
	if count != 0 {
		t.Errorf("expected rollback to leave 0 devices, got %d", count)
	}
}

// --- fixtures ---

func seedVLAN(t *testing.T, db *gorm.DB, vid uint) {
	t.Helper()
	vlan := models.VLAN{
		VID:         vid,
		Name:        "vlan-test",
		DisplayName: "Test",
		SubnetCIDR:  "192.168.0.0/24",
		GatewayIP:   "192.168.0.1",
		IsDeployed:  true,
	}
	if err := db.Create(&vlan).Error; err != nil {
		t.Fatalf("seed VLAN %d: %v", vid, err)
	}
}

func newDevice(vid uint) models.Device {
	class, ok := models.ClassificationForVLAN(vid)
	if !ok {
		class = models.ClassQuarantine
	}
	return models.Device{
		VLANID:          vid,
		Classification:  class,
		ClassifiedBy:    models.ByUser,
		OnboardingState: models.OnboardingPending,
		FirstSeen:       time.Now().UTC(),
		IsActive:        true,
	}
}

func newUser(username string) models.User {
	return models.User{
		Username:          username,
		Role:              models.RoleViewer,
		Status:            models.UserActive,
		PasswordHash:      "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2Ft$aGFzaA",
		PasswordAlgo:      "argon2id",
		PasswordChangedAt: time.Now().UTC(),
	}
}

func newSession(userID, tokenHash string) models.Session {
	now := time.Now().UTC()
	return models.Session{
		UserID:            userID,
		TokenHash:         tokenHash,
		CSRFTokenHash:     "csrf-" + tokenHash,
		CSRFEpoch:         1,
		CreatedAt:         now,
		LastActiveAt:      now,
		IdleExpiresAt:     now.Add(30 * time.Minute),
		AbsoluteExpiresAt: now.Add(12 * time.Hour),
	}
}

// The appliance reported `unable to open database file: out of memory (14)` and the cause was
// neither memory nor SQLite: a relative path resolved against a working directory the hardened
// service was not allowed to write. The message has to say that, or the next person reads it as
// a RAM problem.
func TestOpenExplainsARelativePath(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Skipf("cannot make the directory read-only here: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	_, err := database.Open("securityhub.db", logger.Discard)
	if err == nil {
		t.Skip("this filesystem allowed the write anyway")
	}
	if !strings.Contains(err.Error(), "is relative") {
		t.Errorf("error does not explain the relative path: %v", err)
	}
}

func TestOpenExplainsAMissingDirectory(t *testing.T) {
	_, err := database.Open(filepath.Join(t.TempDir(), "nope", "securityhub.db"), logger.Discard)
	if err == nil {
		t.Fatal("expected an error for a missing parent directory")
	}
	if !strings.Contains(err.Error(), "does not exist") {
		t.Errorf("error does not name the missing directory: %v", err)
	}
}
