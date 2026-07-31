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

// Open connects to SQLite and applies the mandatory pragmas.
//
// The driver is github.com/glebarez/sqlite, backed by modernc.org/sqlite — pure Go. The default
// gorm.io/driver/sqlite wraps mattn/go-sqlite3 and needs CGO, which means fighting the bitbake
// toolchain when this binary is cross-compiled into a Yocto image for ARM. `make arm` exists to
// prove no CGO dependency has crept back in (CLAUDE.md 3.1, 13.2).
//
// The pragmas are not tuning knobs:
//
//   - foreign_keys(1) — SQLite disables foreign keys by default. Without it every relation
//     declared with ON DELETE CASCADE silently does nothing, and the devices.vlan_id -> vlans.vid
//     constraint would not be enforced at all (CLAUDE.md 3.2).
//   - journal_mode(WAL) — readers do not block the single writer.
//   - busy_timeout(5000) — wait rather than fail immediately on a locked database.
//   - synchronous(NORMAL) — the right durability trade-off for WAL on flash storage.
func Open(path string, gormLogger logger.Interface) (*gorm.DB, error) {
	dsn := "file:" + path +
		"?_pragma=foreign_keys(1)" +
		"&_pragma=journal_mode(WAL)" +
		"&_pragma=busy_timeout(5000)" +
		"&_pragma=synchronous(NORMAL)"

	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{
		// Every timestamp the ORM generates is UTC. CLAUDE.md 8 requires UTC RFC3339 on the wire,
		// and the audit hash covers a timestamp, so a local-time row would hash differently after
		// a round-trip through a machine in another zone (DECISIONS.md A31, C8).
		NowFunc: func() time.Time { return time.Now().UTC() },
		Logger:  gormLogger,
		// Relations are loaded explicitly where they are needed. Left on, GORM would also
		// upsert associations on every save, which would let a stale nested struct silently
		// overwrite a row nobody meant to touch.
		FullSaveAssociations: false,
	})
	if err != nil {
		return nil, fmt.Errorf("open database %q: %w", path, err)
	}

	sqlDB, err := db.DB()
	if err != nil {
		return nil, fmt.Errorf("access underlying sql.DB: %w", err)
	}

	// SQLite permits a single writer. One connection removes SQLITE_BUSY entirely, at the cost
	// that any nested database call which does not reuse the active transaction handle will
	// deadlock on the pool — with no error and no timeout. That is why every repository method
	// takes its *gorm.DB explicitly (DECISIONS.md C3, A38).
	//
	// TODO(migrations): revisit once a connection pool is introduced.
	sqlDB.SetMaxOpenConns(1)
	sqlDB.SetMaxIdleConns(1)
	sqlDB.SetConnMaxLifetime(0)

	return db, nil
}

// Migrate creates or updates every table.
//
// AutoMigrate is sufficient for this phase.
// TODO(migrations): switch to versioned migrations (goose or atlas) before Stage 3. SQLite has
// very limited ALTER TABLE support, AutoMigrate cannot drop columns and does not handle CHECK
// constraints — relevant for firewall_rules, where scope determines which foreign key must be
// populated. That invariant is enforced in the service layer for now (CLAUDE.md 3.3).
func Migrate(db *gorm.DB) error {
	if err := db.AutoMigrate(models.All()...); err != nil {
		return fmt.Errorf("automigrate: %w", err)
	}
	return nil
}

// Close releases the connection.
func Close(db *gorm.DB) error {
	sqlDB, err := db.DB()
	if err != nil {
		return err
	}
	return sqlDB.Close()
}

// txKey carries the active transaction handle on a context. Unexported, so no other package can
// plant a handle and have the system layer pick it up.
type txKey struct{}

// WithTx returns a context carrying tx. Tx does this for its callback; call it directly only when
// bridging into code that receives a context but no handle.
func WithTx(ctx context.Context, tx *gorm.DB) context.Context {
	return context.WithValue(ctx, txKey{}, tx)
}

// FromContext returns the transaction handle carried by ctx, or fallback when there is none.
//
// This exists for the system layer. CLAUDE.md 7 declares its interfaces without a *gorm.DB
// parameter — Apply(ctx), Lookup(ctx, mac) — so an implementation that touches the database has
// nowhere to receive the caller's transaction. Holding its own handle instead is not a style
// problem: the reclassification flow calls FirewallRenderer.Apply as step 4 *inside* one
// transaction (CLAUDE.md 8), and with SetMaxOpenConns(1) a second handle blocks on the connection
// pool forever — no error, no timeout, the request simply hangs.
//
// Reads deadlock exactly as readily as writes, so every database-touching implementation must
// resolve its handle through here rather than closing over one.
func FromContext(ctx context.Context, fallback *gorm.DB) *gorm.DB {
	if tx, ok := ctx.Value(txKey{}).(*gorm.DB); ok && tx != nil {
		return tx
	}
	return fallback
}

// Tx runs fn inside a transaction, or joins the caller's if db already has one.
//
// Joining matters more than it looks. With SetMaxOpenConns(1), opening a second transaction while
// one is live blocks forever on the connection pool. Services compose — reclassification calls
// device, lease, firewall and audit repositories inside one transaction (CLAUDE.md 8) — so any
// helper that unconditionally opened its own would hang the request instead of failing it.
//
// fn receives both the handle and a context carrying it. Taking the context is what makes the
// system layer safe: an implementation whose interface hides the handle (see FromContext) still
// finds the live transaction instead of reaching for its own. Passing the outer ctx to such a call
// would reintroduce the deadlock, which is why fn is given a new one rather than reusing its
// argument.
func Tx(ctx context.Context, db *gorm.DB, fn func(ctx context.Context, tx *gorm.DB) error) error {
	if inTransaction(db) {
		tx := db.WithContext(ctx)
		return fn(WithTx(ctx, tx), tx)
	}
	return db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		return fn(WithTx(ctx, tx), tx)
	})
}

// inTransaction reports whether db already represents an open transaction.
func inTransaction(db *gorm.DB) bool {
	if db == nil || db.Statement == nil {
		return false
	}
	committer, ok := db.Statement.ConnPool.(gorm.TxCommitter)
	return ok && committer != nil
}

// Health reports whether the database answers. It is deliberately minimal: /healthz is
// unauthenticated (CLAUDE.md 6.3), so it must not disclose connection statistics, file paths or
// anything else about the appliance's internals.
func Health(ctx context.Context, db *gorm.DB) error {
	sqlDB, err := db.DB()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return sqlDB.PingContext(ctx)
}
