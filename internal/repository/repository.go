// Package repository is the data-access layer.
//
// Every function takes its *gorm.DB as the first parameter and no function closes over a
// package-level handle (DECISIONS.md C3). This is not style. SQLite is opened with
// SetMaxOpenConns(1), so a function that reached for the global handle while a transaction was
// open would block on the connection pool forever — no error, no timeout, just a hung request
// (DECISIONS.md A38). Passing the handle makes that mistake impossible to express.
//
// Repositories are concrete, not interfaces (DECISIONS.md C9): services are tested against a real
// temporary SQLite database, so there is nothing to mock.
package repository

import (
	"errors"
	"time"

	"gorm.io/gorm"

	"security-hub/internal/models"
)

// ErrNotFound is returned when a lookup finds no row. Callers translate it into the domain's own
// 404 code; it is deliberately not an apierr so this package stays free of HTTP concerns.
var ErrNotFound = errors.New("record not found")

// translate converts GORM's sentinel into ours so callers never import gorm just to compare.
func translate(err error) error {
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return ErrNotFound
	}
	return err
}

// Paginate applies limit and offset to a query.
func Paginate(db *gorm.DB, limit, offset int) *gorm.DB {
	if limit > 0 {
		db = db.Limit(limit)
	}
	if offset > 0 {
		db = db.Offset(offset)
	}
	return db
}

// ActiveFirewallRules scopes a query to the rules that are actually enforced at t.
//
// This is the one canonical definition of "active" (DECISIONS.md A20). It is shared by the
// nftables renderer, GET /firewall/rules and the deviation report, because nothing ever deletes an
// expired rule — the database records intent and the kernel enforces expiry via an ipset timeout.
// A read path that forgot this predicate would show, and render, rules that died hours ago.
//
// Callers that want history pass ?include_expired=true and simply do not apply this scope.
func ActiveFirewallRules(t time.Time) func(*gorm.DB) *gorm.DB {
	return func(db *gorm.DB) *gorm.DB {
		return db.Where("enabled = ?", true).
			Where("expires_at IS NULL OR expires_at > ?", t)
	}
}

// CurrentLease scopes a query to the lease a device is using now. Exactly one lease per device
// should satisfy this; the reclassification flow closes the old one before opening the new
// (CLAUDE.md 8).
func CurrentLease(db *gorm.DB) *gorm.DB {
	return db.Where("is_current = ?", true)
}

// PendingOnboarding scopes devices to those awaiting an onboarding decision.
//
// Onboarding has no model of its own: it is a projection over Device (DECISIONS.md A22).
// classified_at IS NULL is what separates a never-classified device from one the IDS placed in
// quarantine, since the IDS path sets both ClassifiedBy and ClassifiedAt.
func PendingOnboarding(db *gorm.DB) *gorm.DB {
	return db.Where("vlan_id = ?", models.VLANQuarantine).
		Where("classified_at IS NULL").
		Where("is_active = ?", true).
		Where("onboarding_state = ?", models.OnboardingPending)
}

// InQuarantine scopes devices to the quarantine segment, whatever put them there — pending
// onboarding, rejected, or automatically isolated by the IDS.
func InQuarantine(db *gorm.DB) *gorm.DB {
	return db.Where("vlan_id = ?", models.VLANQuarantine)
}

// Count runs COUNT(*) for a model under the given scopes. Kept here so list endpoints compute
// their envelope total the same way everywhere.
func Count(db *gorm.DB, model any, scopes ...func(*gorm.DB) *gorm.DB) (int64, error) {
	var n int64
	err := db.Model(model).Scopes(scopes...).Count(&n).Error
	return n, translate(err)
}
