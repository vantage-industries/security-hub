package repository

import (
	"errors"
	"time"

	"gorm.io/gorm"

	"security-hub/internal/models"
)

var ErrNotFound = errors.New("record not found")

func translate(err error) error {
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return ErrNotFound
	}
	return err
}

func Paginate(db *gorm.DB, limit, offset int) *gorm.DB {
	if limit > 0 {
		db = db.Limit(limit)
	}
	if offset > 0 {
		db = db.Offset(offset)
	}
	return db
}

func ActiveFirewallRules(t time.Time) func(*gorm.DB) *gorm.DB {
	return func(db *gorm.DB) *gorm.DB {
		return db.Where("enabled = ?", true).
			Where("expires_at IS NULL OR expires_at > ?", t)
	}
}

func CurrentLease(db *gorm.DB) *gorm.DB {
	return db.Where("is_current = ?", true)
}

func PendingOnboarding(db *gorm.DB) *gorm.DB {
	return db.Where("vlan_id = ?", models.VLANQuarantine).
		Where("classified_at IS NULL").
		Where("is_active = ?", true).
		Where("onboarding_state = ?", models.OnboardingPending)
}

func InQuarantine(db *gorm.DB) *gorm.DB {
	return db.Where("vlan_id = ?", models.VLANQuarantine)
}

func Count(db *gorm.DB, model any, scopes ...func(*gorm.DB) *gorm.DB) (int64, error) {
	var n int64
	err := db.Model(model).Scopes(scopes...).Count(&n).Error
	return n, translate(err)
}
