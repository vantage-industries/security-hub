package models

import (
	"time"

	"gorm.io/gorm"
)

type Role string

const (
	RoleOwner    Role = "owner"    // full control, incl. user management
	RoleAdmin    Role = "admin"    // full network/security control, limited user management
	RoleOperator Role = "operator" // day-to-day operation, no policy or user changes
	RoleViewer   Role = "viewer"   // read-only
)

func (r Role) Valid() bool {
	switch r {
	case RoleOwner, RoleAdmin, RoleOperator, RoleViewer:
		return true
	}
	return false
}

type UserStatus string

const (
	UserActive   UserStatus = "active"
	UserDisabled UserStatus = "disabled"
	UserLocked   UserStatus = "locked"
)

func (s UserStatus) Valid() bool {
	switch s {
	case UserActive, UserDisabled, UserLocked:
		return true
	}
	return false
}

type User struct {
	gorm.Model
	ID       string `gorm:"primarykey;type:text"`
	Username string `gorm:"uniqueIndex;not null"`
	Email    string `gorm:"index"`
	FullName string

	Role   Role       `gorm:"not null;index"`
	Status UserStatus `gorm:"not null;default:active;index"`

	PasswordHash       string    `gorm:"not null" json:"-"`
	PasswordAlgo       string    `gorm:"not null" json:"-"` // "argon2id"
	PasswordChangedAt  time.Time `gorm:"not null"`
	MustChangePassword bool      `gorm:"not null;default:false"`
	TOTPSecret         string    `gorm:"type:text" json:"-"`
	TOTPEnabled        bool      `gorm:"not null;default:false"`
	TOTPConfirmedAt    *time.Time

	FailedLoginCount int `gorm:"not null;default:0"`
	LockedUntil      *time.Time
	LastLoginAt      *time.Time
	LastLoginIP      string

	CreatedBy *string // User.ID of the creator; null for the bootstrap owner
}

func (u User) IsLockedAt(t time.Time) bool {
	return u.LockedUntil != nil && u.LockedUntil.After(t)
}

func (u User) CanAuthenticate(t time.Time) bool {
	return u.Status == UserActive && !u.IsLockedAt(t)
}

type RecoveryCode struct {
	ID       uint   `gorm:"primaryKey"`
	UserID   string `gorm:"not null;index"`
	CodeHash string `gorm:"not null" json:"-"`

	UsedAt    *time.Time
	CreatedAt time.Time
}

type TOTPUsage struct {
	ID     uint      `gorm:"primaryKey"`
	UserID string    `gorm:"not null;index:idx_totp_user_step,unique"`
	Step   int64     `gorm:"not null;index:idx_totp_user_step,unique"`
	UsedAt time.Time `gorm:"not null;index"`
}

type SetupToken struct {
	ID         uint      `gorm:"primaryKey"`
	TokenHash  string    `gorm:"uniqueIndex;not null" json:"-"`
	CreatedAt  time.Time `gorm:"not null"`
	ExpiresAt  *time.Time
	ConsumedAt *time.Time
}

func (s SetupToken) IsUsableAt(t time.Time) bool {
	return s.ConsumedAt == nil && (s.ExpiresAt == nil || s.ExpiresAt.After(t))
}
