package repository

import (
	"time"

	"gorm.io/gorm"

	"security-hub/internal/models"
)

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
