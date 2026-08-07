package database

import (
	"context"
	"fmt"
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
		return nil, fmt.Errorf("open database %q: %w", path, err)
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
