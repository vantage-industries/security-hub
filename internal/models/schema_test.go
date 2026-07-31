package models_test

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"security-hub/internal/database"
	"security-hub/internal/models"
)

func migratedDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := database.Open(filepath.Join(t.TempDir(), "schema.db"), logger.Discard)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = database.Close(db) })
	if err := database.Migrate(db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db
}

// TestNoMangledIdentifiers guards against GORM's naming strategy splitting an initialism character
// by character. It knows ID, API and a few others; it does not know VID, CIDR, OUI, PSK or TOTP,
// and turns them into v_id, subnet_c_id_r, o_ui_vendor and so on (DECISIONS.md A46).
//
// This is worth a standing test rather than a one-off fix. The names are only visible in generated
// DDL, so a field added later goes unnoticed until someone writes SQL against it — and by then the
// column name is in a released schema and renaming it needs a migration.
//
// The heuristic: any identifier with a single-character segment next to others is suspect. No
// legitimate column in this schema looks like that.
func TestNoMangledIdentifiers(t *testing.T) {
	db := migratedDB(t)

	var tables []string
	if err := db.Raw(
		"SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
	).Scan(&tables).Error; err != nil {
		t.Fatalf("list tables: %v", err)
	}
	if len(tables) == 0 {
		t.Fatal("no tables found; migration did not run")
	}

	identifier := regexp.MustCompile("`([a-z0-9_]+)`")
	for _, table := range tables {
		if suspicious(table) {
			t.Errorf("table %q looks like a mangled initialism; add a TableName() method", table)
		}

		var ddl string
		if err := db.Raw("SELECT sql FROM sqlite_master WHERE name = ?", table).Scan(&ddl).Error; err != nil {
			t.Fatalf("read ddl for %s: %v", table, err)
		}
		seen := make(map[string]bool)
		for _, match := range identifier.FindAllStringSubmatch(ddl, -1) {
			name := match[1]
			if seen[name] {
				continue
			}
			seen[name] = true
			if suspicious(name) {
				t.Errorf("table %q: identifier %q looks like a mangled initialism; "+
					"add an explicit gorm:\"column:...\" tag", table, name)
			}
		}
	}
}

// suspicious reports whether an identifier contains a single-character segment alongside others,
// which is what initialism mangling produces.
func suspicious(name string) bool {
	segments := strings.Split(name, "_")
	if len(segments) < 2 {
		return false
	}
	for _, s := range segments {
		if len(s) == 1 {
			return true
		}
	}
	return false
}

// TestExpectedColumnNames pins the specific names that hand-written SQL depends on. These are
// referenced in raw query strings — an Order clause or a Where — where a rename would not be a
// compile error but a runtime "no such column".
func TestExpectedColumnNames(t *testing.T) {
	db := migratedDB(t)

	expected := map[any][]string{
		&models.VLAN{}:      {"vid", "subnet_cidr", "is_deployed", "policy_profile_id"},
		&models.Device{}:    {"vlan_id", "psk_id", "classified_at", "onboarding_state", "is_active"},
		&models.DeviceMAC{}: {"mac", "oui_vendor", "is_randomized"},
		&models.IPLease{}:   {"ip_address", "is_current", "vlan_id"},
		&models.FirewallRule{}: {
			"scope", "vlan_id", "device_id", "origin", "origin_ref",
			"dst_zone", "dst_ip", "dst_port", "expires_at", "enabled",
		},
		&models.OUIVendor{}: {"prefix", "prefix_len"},
		&models.User{}:      {"password_hash", "totp_secret", "failed_login_count", "locked_until"},
		&models.Session{}:   {"token_hash", "csrf_token_hash", "csrf_epoch", "idle_expires_at"},
		&models.AuditLog{}:  {"actor_user_id", "resource_type", "prev_hash", "hash", "timestamp"},
	}

	for model, columns := range expected {
		for _, col := range columns {
			if !db.Migrator().HasColumn(model, col) {
				t.Errorf("%T is missing the expected column %q", model, col)
			}
		}
	}
}

// TestExpectedTableNames pins the table names the spec refers to.
func TestExpectedTableNames(t *testing.T) {
	db := migratedDB(t)

	for _, table := range []string{
		"vlans", "devices", "device_macs", "ip_leases", "device_sessions",
		"device_fingerprints", "device_psks", "firewall_rules", "firewall_generations",
		"policy_profiles", "policy_rules", "alerts", "dns_domains", "oui_vendors",
		"wifi_settings", "users", "recovery_codes", "totp_usages", "setup_tokens",
		"sessions", "audit_logs",
	} {
		if !db.Migrator().HasTable(table) {
			t.Errorf("expected table %q does not exist", table)
		}
	}
}
