package models

import (
	"time"

	"gorm.io/gorm"
)

const (
	RevokedLogout         = "logout"
	RevokedLogoutAll      = "logout_all"
	RevokedPasswordChange = "password_change"
	RevokedRoleChange     = "role_change"
	RevokedAdminRevoke    = "admin_revoke"
	RevokedExpired        = "expired"
	RevokedMFAChange      = "mfa_change"
)

type Session struct {
	ID     string `gorm:"primaryKey;type:text"`
	UserID string `gorm:"not null;index"`

	TokenHash     string `gorm:"uniqueIndex;not null" json:"-"`
	CSRFTokenHash string `gorm:"not null" json:"-"`
	CSRFEpoch     uint   `gorm:"not null;default:1"`

	IPAddress string
	UserAgent string

	CreatedAt         time.Time `gorm:"not null"`
	LastActiveAt      time.Time `gorm:"not null;index"`
	IdleExpiresAt     time.Time `gorm:"not null;index"`
	AbsoluteExpiresAt time.Time `gorm:"not null;index"`

	RevokedAt     *time.Time
	RevokedReason string
}

func (s Session) IsValidAt(t time.Time) bool {
	return s.RevokedAt == nil && s.IdleExpiresAt.After(t) && s.AbsoluteExpiresAt.After(t)
}

type AuditResult string

const (
	AuditSuccess AuditResult = "success"
	AuditFailure AuditResult = "failure"
	AuditDenied  AuditResult = "denied"
)

func (r AuditResult) Valid() bool {
	switch r {
	case AuditSuccess, AuditFailure, AuditDenied:
		return true
	}
	return false
}

const GenesisPrevHash = "0000000000000000000000000000000000000000000000000000000000000000"

// AuditLog is one tamper-evident accountability record.
//
// This is the "second A" most implementations skip, and for this product it is a feature rather
// than overhead (CLAUDE.md 6.4).
//
// Append-only by design. It must never gain UpdatedAt or DeletedAt: mutable-row semantics would
// undermine the hash chain (CLAUDE.md 5.4). The repository exposes only Append and read methods,
// and no update or delete endpoint exists.
// TODO(migrations): add SQLite triggers rejecting UPDATE and DELETE on audit_logs, to enforce
// this at the storage layer rather than by convention.
type AuditLog struct {
	ID            uint      `gorm:"primaryKey"`
	Timestamp     time.Time `gorm:"not null;index:idx_audit_ts,sort:desc"`
	ActorUserID   *string   `gorm:"index"` // null for system or unauthenticated actions
	ActorUsername string
	ActorRole     string
	SessionID     *string

	Action       string      `gorm:"not null;index"` // e.g. "device.classify"
	ResourceType string      `gorm:"index"`          // device|vlan|firewall_rule|user|session
	ResourceID   string      `gorm:"index"`
	Result       AuditResult `gorm:"not null;index"`

	IPAddress string
	UserAgent string
	Details   string `gorm:"type:text"`
	PrevHash  string `gorm:"not null"`
	Hash      string `gorm:"not null"`
}

func (AuditLog) BeforeUpdate(*gorm.DB) error {
	return ErrAuditImmutable
}

// BeforeDelete blocks deletion of an audit record. See BeforeUpdate.
func (AuditLog) BeforeDelete(*gorm.DB) error {
	return ErrAuditImmutable
}
