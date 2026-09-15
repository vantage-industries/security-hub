package mock_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"security-hub/internal/database"
	"security-hub/internal/models"
	"security-hub/internal/system/mock"
)

// The reclassification flow runs as one transaction and calls into the system layer from inside it
// The spec declares those interfaces without a *gorm.DB parameter, so an
// implementation that kept its own handle would open a second connection against
// SetMaxOpenConns(1) and block on the pool forever — no error, no timeout, the request just hangs
//
// Every test here therefore runs under a deadline. A regression does not produce a wrong value; it
// produces silence, and a test without a deadline would hang the whole suite instead of failing.

const txTestTimeout = 5 * time.Second

func testFirewallOptions() mock.FirewallOptions {
	return mock.FirewallOptions{WANInterface: "eth0", DNSInterception: true}
}

func newTxDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := database.Open(filepath.Join(t.TempDir(), "tx.db"), logger.Discard)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = database.Close(db) })
	if err := database.Migrate(db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db
}

func seedTxFixtures(t *testing.T, db *gorm.DB) {
	t.Helper()

	vlan := models.VLAN{
		VID: models.VLANIoT, Name: "iot", DisplayName: "IoT",
		SubnetCIDR: "192.168.50.0/24", GatewayIP: "192.168.50.1", IsDeployed: true,
	}
	if err := db.Create(&vlan).Error; err != nil {
		t.Fatalf("seed vlan: %v", err)
	}

	vid := models.VLANIoT
	rule := models.FirewallRule{
		Scope: models.ScopeVLAN, VLANID: &vid,
		Origin: models.OriginProfile, Priority: 10,
		Direction: models.DirectionEgress, DstZone: "internet",
		Action: models.ActionAccept, Enabled: true,
	}
	if err := db.Create(&rule).Error; err != nil {
		t.Fatalf("seed rule: %v", err)
	}

	vendor := models.OUIVendor{Prefix: "5ce931", PrefixLen: 24, Vendor: "TP-Link", Registry: models.RegistryMAL}
	if err := db.Create(&vendor).Error; err != nil {
		t.Fatalf("seed oui: %v", err)
	}
}

// runUnderDeadline fails the test if fn has not returned by txTestTimeout, rather than letting the
// suite hang until the harness kills it.
func runUnderDeadline(t *testing.T, what string, fn func(ctx context.Context) error) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), txTestTimeout)
	defer cancel()

	done := make(chan error, 1)
	go func() { done <- fn(ctx) }()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	case <-ctx.Done():
		t.Fatalf("%s deadlocked inside the caller's transaction: the implementation is not "+
			"resolving its handle via database.FromContext", what)
	}
}

// Apply no longer touches the database at all — the reconciler owns the bookkeeping — so the
// property to defend inverted: even called inside a transaction, Apply must leave no rows.
func TestFirewallApplyTouchesNoDatabaseState(t *testing.T) {
	db := newTxDB(t)
	seedTxFixtures(t, db)
	renderer := mock.NewFirewallRenderer(db, testFirewallOptions())

	runUnderDeadline(t, "FirewallRenderer.Apply", func(ctx context.Context) error {
		return database.Tx(ctx, db, func(txCtx context.Context, _ *gorm.DB) error {
			return renderer.Apply(txCtx, 1, "table inet securityhub {}\n")
		})
	})

	var count int64
	db.Model(&models.FirewallGeneration{}).Count(&count)
	if count != 0 {
		t.Errorf("Apply persisted %d generations; the reconciler owns that bookkeeping now", count)
	}
}

func TestFirewallRenderInsideTransaction(t *testing.T) {
	db := newTxDB(t)
	seedTxFixtures(t, db)
	renderer := mock.NewFirewallRenderer(db, testFirewallOptions())

	runUnderDeadline(t, "FirewallRenderer.Render", func(ctx context.Context) error {
		return database.Tx(ctx, db, func(txCtx context.Context, _ *gorm.DB) error {
			_, err := renderer.Render(txCtx)
			return err
		})
	})
}

// A read deadlocks exactly as readily as a write, and onboarding does resolve a vendor inside the
// classification transaction.
func TestOUILookupInsideTransaction(t *testing.T) {
	db := newTxDB(t)
	seedTxFixtures(t, db)
	resolver := mock.NewOUIResolver(db)

	var vendor string
	runUnderDeadline(t, "OUIResolver.Lookup", func(ctx context.Context) error {
		return database.Tx(ctx, db, func(txCtx context.Context, _ *gorm.DB) error {
			v, _, err := resolver.Lookup(txCtx, "5c:e9:31:aa:bb:cc")
			vendor = v
			return err
		})
	})

	if vendor != "TP-Link" {
		t.Errorf("vendor = %q, want TP-Link", vendor)
	}
}

// Outside a transaction the fallback handle must still work — the seed and the periodic reconciler
// call these with a plain context.
func TestWorksOutsideTransaction(t *testing.T) {
	db := newTxDB(t)
	seedTxFixtures(t, db)

	if _, err := mock.NewFirewallRenderer(db, testFirewallOptions()).Render(context.Background()); err != nil {
		t.Errorf("Render outside a transaction: %v", err)
	}
	if _, _, err := mock.NewOUIResolver(db).Lookup(context.Background(), "5ce931aabbcc"); err != nil {
		t.Errorf("Lookup outside a transaction: %v", err)
	}
}
