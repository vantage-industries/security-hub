package repository

import (
	"time"

	"gorm.io/gorm"

	"security-hub/internal/models"
)

// audit_logs is append-only by design (CLAUDE.md 6.4). This file exposes a read path only, and no
// Update or Delete function. models.AuditLog.BeforeUpdate/BeforeDelete already reject mutation at
// the ORM layer; not defining the functions here means there is no call site for a future edit to
// accidentally reach for.
//
// There is deliberately no Append or GetLast here either. internal/auth/audit.go owns the append
// operation end to end — it reads the chain head, assigns the ID, computes the hash and inserts,
// all under one mutex (DECISIONS.md A31) — so a repository-level Append would just be a second,
// unsynchronised way to reach the same table.

// AuditFilter narrows GET /audit to CLAUDE.md 6.5's query parameters
// (?actor=&action=&resource_type=&result=&from=&to=).
type AuditFilter struct {
	ActorUserID  *string
	Action       string
	ResourceType string
	Result       *models.AuditResult
	From         *time.Time
	To           *time.Time
}

func (f AuditFilter) apply(db *gorm.DB) *gorm.DB {
	if f.ActorUserID != nil {
		db = db.Where("actor_user_id = ?", *f.ActorUserID)
	}
	if f.Action != "" {
		db = db.Where("action = ?", f.Action)
	}
	if f.ResourceType != "" {
		db = db.Where("resource_type = ?", f.ResourceType)
	}
	if f.Result != nil {
		db = db.Where("result = ?", *f.Result)
	}
	if f.From != nil {
		db = db.Where("timestamp >= ?", *f.From)
	}
	if f.To != nil {
		db = db.Where("timestamp <= ?", *f.To)
	}
	return db
}

// ListAuditLogs returns the page of audit entries matching filter plus the unpaginated total the
// §8 envelope needs, most recent first — the natural order for an audit-trail view. Chain
// verification reads in ID order instead, and lives in internal/auth (see auth.VerifyChain).
//
// Named for its aggregate rather than as a bare List: this package holds every aggregate's access
// functions, so `repository.List(...)` at a call site would say nothing about what it lists.
func ListAuditLogs(db *gorm.DB, filter AuditFilter, limit, offset int) ([]models.AuditLog, int64, error) {
	total, err := Count(db, &models.AuditLog{}, filter.apply)
	if err != nil {
		return nil, 0, err
	}
	var items []models.AuditLog
	q := db.Scopes(filter.apply).Order("timestamp DESC")
	if err := Paginate(q, limit, offset).Find(&items).Error; err != nil {
		return nil, 0, translate(err)
	}
	return items, total, nil
}

// There is deliberately no cursor-based chain iterator here.
//
// The obvious shape — hold an open sql.Rows and call a callback per record — is a deadlock waiting
// for a caller. With SetMaxOpenConns(1) the cursor occupies the only connection, so the moment a
// callback touched the database the walk would block on itself forever, with no error and no
// timeout (DECISIONS.md A38). auth.VerifyChain reads in bounded batches instead: it keeps the
// memory ceiling that a cursor was meant to provide, without holding the connection open across
// caller code.
