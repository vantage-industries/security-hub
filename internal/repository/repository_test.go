package repository_test

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"security-hub/internal/database"
	"security-hub/internal/models"
	"security-hub/internal/repository"
)

// newTestDB mirrors internal/database/database_test.go's pattern: a file-backed database, not
// :memory:, so the pragmas under test (foreign_keys, WAL) behave realistically.
func newTestDB(t *testing.T) *gorm.DB {
	t.Helper()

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

// TestActiveFirewallRulesScope pins DECISIONS.md A20: the ipset the database describes still
// carries an expired rule in the kernel's absence, but the database itself never deletes the row —
// "the kernel enforces expiry". Every read path must apply the ActiveFirewallRules scope rather
// than reimplement the expiry condition, so this pins the scope's own behaviour directly.
func TestActiveFirewallRulesScope(t *testing.T) {
	db := newTestDB(t)
	seedVLAN(t, db, models.VLANTrusted)

	now := time.Now().UTC()
	past := now.Add(-time.Hour)
	future := now.Add(time.Hour)

	rules := []models.FirewallRule{
		{Scope: models.ScopeVLAN, VLANID: ptr(models.VLANTrusted), Origin: models.OriginProfile,
			Priority: 10, Direction: models.DirectionEgress, Action: models.ActionAccept,
			Enabled: true, ExpiresAt: nil}, // null expiry: never expires, must stay active
		{Scope: models.ScopeVLAN, VLANID: ptr(models.VLANTrusted), Origin: models.OriginUser,
			Priority: 20, Direction: models.DirectionEgress, Action: models.ActionAccept,
			Enabled: true, ExpiresAt: &past}, // expired: must be excluded
		{Scope: models.ScopeVLAN, VLANID: ptr(models.VLANTrusted), Origin: models.OriginIDSAuto,
			Priority: 30, Direction: models.DirectionEgress, Action: models.ActionDrop,
			Enabled: true, ExpiresAt: &future}, // not yet expired: must stay active
	}
	for i := range rules {
		if err := db.Create(&rules[i]).Error; err != nil {
			t.Fatalf("create rule %d: %v", i, err)
		}
	}

	var active []models.FirewallRule
	if err := db.Scopes(repository.ActiveFirewallRules(now)).Find(&active).Error; err != nil {
		t.Fatalf("query active rules: %v", err)
	}

	if len(active) != 2 {
		t.Fatalf("expected 2 active rules (null-expiry + future-expiry), got %d", len(active))
	}
	for _, r := range active {
		if r.Priority == 20 {
			t.Errorf("expired rule (priority 20) leaked through ActiveFirewallRules")
		}
	}

	// ListFirewallRules must agree with the scope by default, and include everything when the
	// caller explicitly asks for history.
	items, total, err := repository.ListFirewallRules(db, repository.FirewallRuleFilter{}, now, 0, 0)
	if err != nil {
		t.Fatalf("ListFirewallRules: %v", err)
	}
	if total != 2 || len(items) != 2 {
		t.Fatalf("ListFirewallRules default: got total=%d len=%d, want 2 and 2", total, len(items))
	}

	_, historyTotal, err := repository.ListFirewallRules(db, repository.FirewallRuleFilter{IncludeExpired: true}, now, 0, 0)
	if err != nil {
		t.Fatalf("ListFirewallRules include_expired: %v", err)
	}
	if historyTotal != 3 {
		t.Fatalf("ListFirewallRules include_expired: got total=%d, want 3", historyTotal)
	}
}

// TestRevokeAllForUserSparesExcepted pins CLAUDE.md 6.2/13.8: changing a password revokes every
// other session belonging to that user, but the session that authenticated the change itself must
// survive, or the caller is logged out by their own password change.
func TestRevokeAllForUserSparesExcepted(t *testing.T) {
	db := newTestDB(t)
	user := newUser("alice", models.RoleAdmin, models.UserActive)
	if err := db.Create(&user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	survivor := newSession(user.ID, "hash-survivor")
	victimA := newSession(user.ID, "hash-victim-a")
	victimB := newSession(user.ID, "hash-victim-b")
	for _, s := range []*models.Session{&survivor, &victimA, &victimB} {
		if err := db.Create(s).Error; err != nil {
			t.Fatalf("create session: %v", err)
		}
	}

	if err := repository.RevokeAllForUser(db, user.ID, survivor.ID, models.RevokedPasswordChange); err != nil {
		t.Fatalf("RevokeAllForUser: %v", err)
	}

	reloadedSurvivor, err := repository.GetSession(db, survivor.ID)
	if err != nil {
		t.Fatalf("get survivor: %v", err)
	}
	if reloadedSurvivor.RevokedAt != nil {
		t.Errorf("the excepted session was revoked; RevokeAllForUser must spare it")
	}

	for _, id := range []string{victimA.ID, victimB.ID} {
		s, err := repository.GetSession(db, id)
		if err != nil {
			t.Fatalf("get victim %s: %v", id, err)
		}
		if s.RevokedAt == nil {
			t.Errorf("session %s was not revoked", id)
		}
		if s.RevokedReason != models.RevokedPasswordChange {
			t.Errorf("session %s has reason %q, want %q", id, s.RevokedReason, models.RevokedPasswordChange)
		}
	}
}

// TestDeviceSoftDeleteFreesMACForReOnboarding pins DECISIONS.md A8/A9: DeviceMAC.MAC carries a
// unique index that survives a soft delete, so re-onboarding the same physical hardware (which
// presents the same MAC again) must not collide with a tombstoned row. SoftDelete hard-deletes
// DeviceMAC rows specifically to keep that path open.
func TestDeviceSoftDeleteFreesMACForReOnboarding(t *testing.T) {
	db := newTestDB(t)
	seedVLAN(t, db, models.VLANIoT)
	seedVLAN(t, db, models.VLANQuarantine) // re-onboarding lands the replacement device back in quarantine

	const mac = "aabbccddeeff"

	device := newDevice(models.VLANIoT)
	if err := db.Create(&device).Error; err != nil {
		t.Fatalf("create device: %v", err)
	}
	deviceMAC := models.DeviceMAC{DeviceID: device.ID, MAC: mac, FirstSeen: time.Now().UTC()}
	if err := db.Create(&deviceMAC).Error; err != nil {
		t.Fatalf("create device MAC: %v", err)
	}
	lease := models.IPLease{DeviceID: device.ID, MAC: mac, IPAddress: "10.0.50.42", VLANID: models.VLANIoT,
		IsCurrent: true, LeaseStart: time.Now().UTC()}
	if err := db.Create(&lease).Error; err != nil {
		t.Fatalf("create lease: %v", err)
	}
	session := models.DeviceSession{DeviceID: device.ID, MAC: mac, VLANID: models.VLANIoT, ConnectedAt: time.Now().UTC()}
	if err := db.Create(&session).Error; err != nil {
		t.Fatalf("create device session: %v", err)
	}
	rule := models.FirewallRule{Scope: models.ScopeDevice, DeviceID: &device.ID, Origin: models.OriginUser,
		Priority: 5, Direction: models.DirectionEgress, Action: models.ActionAccept, Enabled: true}
	if err := db.Create(&rule).Error; err != nil {
		t.Fatalf("create device-scoped firewall rule: %v", err)
	}

	if err := repository.SoftDelete(db, device.ID); err != nil {
		t.Fatalf("SoftDelete: %v", err)
	}

	// The device itself is soft-deleted, not gone.
	if _, err := repository.GetDevice(db, device.ID); err != repository.ErrNotFound {
		t.Errorf("GetDevice after SoftDelete: got %v, want ErrNotFound (default scope excludes soft-deleted rows)", err)
	}

	// The MAC row must be gone entirely (hard-deleted), which is what re-onboarding depends on.
	var macCount int64
	db.Model(&models.DeviceMAC{}).Where("mac = ?", mac).Count(&macCount)
	if macCount != 0 {
		t.Fatalf("expected the DeviceMAC row to be hard-deleted, found %d still present", macCount)
	}

	// Re-onboarding the same physical hardware means a new Device claims the same MAC. Without
	// the hard delete above this collides on DeviceMAC.MAC's unique index.
	newDeviceForSameHardware := newDevice(models.VLANQuarantine)
	if err := db.Create(&newDeviceForSameHardware).Error; err != nil {
		t.Fatalf("create replacement device: %v", err)
	}
	reOnboarded := models.DeviceMAC{DeviceID: newDeviceForSameHardware.ID, MAC: mac, FirstSeen: time.Now().UTC()}
	if err := db.Create(&reOnboarded).Error; err != nil {
		t.Fatalf("re-onboarding the same MAC failed, the unique index still blocks it: %v", err)
	}

	// Bonus assertions: the rest of SoftDelete's side effects (CLAUDE.md 8, DECISIONS.md A8).
	var reloadedLease models.IPLease
	if err := db.First(&reloadedLease, lease.ID).Error; err != nil {
		t.Fatalf("reload lease: %v", err)
	}
	if reloadedLease.IsCurrent {
		t.Errorf("lease is still marked current after device soft delete")
	}

	var reloadedSession models.DeviceSession
	if err := db.First(&reloadedSession, session.ID).Error; err != nil {
		t.Fatalf("reload session: %v", err)
	}
	if reloadedSession.DisconnectedAt == nil {
		t.Errorf("open device session was not closed by soft delete")
	}

	var reloadedRule models.FirewallRule
	if err := db.First(&reloadedRule, rule.ID).Error; err != nil {
		t.Fatalf("reload firewall rule: %v", err)
	}
	if reloadedRule.Enabled {
		t.Errorf("device-scoped firewall rule was not disabled by soft delete")
	}
}

// TestCountActiveOwnersIgnoresDisabledAndDeleted pins DECISIONS.md A27's last-owner guard: only a
// role=owner, status=active, not-soft-deleted row should count, or the guard could be defeated by
// disabling or deleting every owner but one already-disabled account.
func TestCountActiveOwnersIgnoresDisabledAndDeleted(t *testing.T) {
	db := newTestDB(t)

	activeOwner := newUser("owner-active", models.RoleOwner, models.UserActive)
	disabledOwner := newUser("owner-disabled", models.RoleOwner, models.UserDisabled)
	deletedOwner := newUser("owner-deleted", models.RoleOwner, models.UserActive)
	activeAdmin := newUser("admin-active", models.RoleAdmin, models.UserActive)
	for _, u := range []*models.User{&activeOwner, &disabledOwner, &deletedOwner, &activeAdmin} {
		if err := db.Create(u).Error; err != nil {
			t.Fatalf("create user: %v", err)
		}
	}

	if err := repository.SoftDeleteUser(db, deletedOwner.ID); err != nil {
		t.Fatalf("SoftDeleteUser: %v", err)
	}

	count, err := repository.CountActiveOwners(db)
	if err != nil {
		t.Fatalf("CountActiveOwners: %v", err)
	}
	if count != 1 {
		t.Fatalf("CountActiveOwners = %d, want 1 (disabled and soft-deleted owners must not count)", count)
	}
}

// --- fixtures ---

func seedVLAN(t *testing.T, db *gorm.DB, vid uint) {
	t.Helper()
	vlan := models.VLAN{
		VID:         vid,
		Name:        fmt.Sprintf("vlan-test-%d", vid),
		DisplayName: "Test",
		SubnetCIDR:  "10.0.0.0/24",
		GatewayIP:   "10.0.0.1",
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

func newUser(username string, role models.Role, status models.UserStatus) models.User {
	return models.User{
		Username:          username,
		Role:              role,
		Status:            status,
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

func ptr[T any](v T) *T { return &v }
