package database

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"security-hub/internal/models"
)

func Open(path string, gormLogger logger.Interface) (*gorm.DB, error) {
	dsn := "file:" + path +
		"?_pragma=foreign_keys(1)" +
		"&_pragma=journal_mode(WAL)" +
		"&_pragma=busy_timeout(5000)" +
		"&_pragma=synchronous(NORMAL)"

	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{
		NowFunc:              func() time.Time { return time.Now().UTC() },
		Logger:               gormLogger,
		FullSaveAssociations: false,
	})
	if err != nil {
		return nil, fmt.Errorf("open database %q: %w%s", path, err, openHint(path))
	}

	sqlDB, err := db.DB()
	if err != nil {
		return nil, fmt.Errorf("access underlying sql.DB: %w", err)
	}

	// TODO(migrations): revisit once a connection pool is introduced.
	sqlDB.SetMaxOpenConns(1)
	sqlDB.SetMaxIdleConns(1)
	sqlDB.SetConnMaxLifetime(0)

	return db, nil
}

// TODO(migrations): switch to versioned migrations (goose or atlas) before Stage 3. SQLite has
func Migrate(db *gorm.DB) error {
	if err := db.AutoMigrate(models.All()...); err != nil {
		return fmt.Errorf("automigrate: %w", err)
	}
	return nil
}

func Close(db *gorm.DB) error {
	sqlDB, err := db.DB()
	if err != nil {
		return err
	}
	return sqlDB.Close()
}

type txKey struct{}

func WithTx(ctx context.Context, tx *gorm.DB) context.Context {
	return context.WithValue(ctx, txKey{}, tx)
}

func FromContext(ctx context.Context, fallback *gorm.DB) *gorm.DB {
	if tx, ok := ctx.Value(txKey{}).(*gorm.DB); ok && tx != nil {
		return tx
	}
	return fallback
}

func Tx(ctx context.Context, db *gorm.DB, fn func(ctx context.Context, tx *gorm.DB) error) error {
	if inTransaction(db) {
		tx := db.WithContext(ctx)
		return fn(WithTx(ctx, tx), tx)
	}
	return db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		return fn(WithTx(ctx, tx), tx)
	})
}

func inTransaction(db *gorm.DB) bool {
	if db == nil || db.Statement == nil {
		return false
	}
	committer, ok := db.Statement.ConnPool.(gorm.TxCommitter)
	return ok && committer != nil
}

func Health(ctx context.Context, db *gorm.DB) error {
	sqlDB, err := db.DB()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return sqlDB.PingContext(ctx)
}

// VLANInterface resolves a segment's kernel interface name. It lives here rather than in the
// repository because the only caller is startup wiring, before any service exists.
func VLANInterface(db *gorm.DB, vid uint) (string, error) {
	var vlan models.VLAN
	if err := db.Limit(1).Find(&vlan, "vid = ?", vid).Error; err != nil {
		return "", err
	}
	if vlan.VID == 0 {
		return "", fmt.Errorf("vlan %d not found", vid)
	}
	if vlan.InterfaceName == "" {
		return "", fmt.Errorf("vlan %d has no interface name", vid)
	}
	return vlan.InterfaceName, nil
}

// openHint explains a failed open in terms an operator can act on.
//
// SQLite reports a directory it cannot write as SQLITE_CANTOPEN, which the pure-Go driver
// surfaces as "out of memory (14)" — a message that sends people looking at RAM. The usual
// cause on this appliance is neither memory nor SQLite: a relative path resolved against a
// working directory the service is not allowed to write, which is exactly what a hardened
// systemd unit with ProtectSystem=strict produces.
func openHint(path string) string {
	if !filepath.IsAbs(path) {
		cwd, err := os.Getwd()
		if err != nil {
			cwd = "the working directory"
		}
		return fmt.Sprintf(" (database.path %q is relative, so it resolves under %s — "+
			"set an absolute path the service may write, e.g. /var/lib/securityhub/securityhub.db)",
			path, cwd)
	}

	dir := filepath.Dir(path)
	info, err := os.Stat(dir)
	switch {
	case err != nil:
		return fmt.Sprintf(" (the directory %s does not exist or is unreadable)", dir)
	case !info.IsDir():
		return fmt.Sprintf(" (%s is not a directory)", dir)
	}
	// Probe rather than inspect the mode: ownership, ACLs and a read-only mount all produce the
	// same failure, and only an attempted write distinguishes "may I" from "does it look like I
	// may".
	probe, err := os.CreateTemp(dir, ".securityhub-write-probe-*")
	if err != nil {
		return fmt.Sprintf(" (%s is not writable by this process: %v)", dir, err)
	}
	_ = probe.Close()
	_ = os.Remove(probe.Name())
	return ""
}
