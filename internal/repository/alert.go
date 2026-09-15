package repository

import (
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"security-hub/internal/models"
)

type AlertFilter struct {
	Severity     *models.Severity
	DeviceID     *string
	Since        *time.Time
	Acknowledged *bool
}

func (f AlertFilter) apply(db *gorm.DB) *gorm.DB {
	if f.Severity != nil {
		db = db.Where("severity = ?", *f.Severity)
	}
	if f.DeviceID != nil {
		db = db.Where("device_id = ?", *f.DeviceID)
	}
	if f.Since != nil {
		db = db.Where("timestamp >= ?", *f.Since)
	}
	if f.Acknowledged != nil {
		db = db.Where("acknowledged = ?", *f.Acknowledged)
	}
	return db
}

func ListAlerts(db *gorm.DB, filter AlertFilter, limit, offset int) ([]models.Alert, int64, error) {
	total, err := Count(db, &models.Alert{}, filter.apply)
	if err != nil {
		return nil, 0, err
	}
	var items []models.Alert
	q := db.Scopes(filter.apply).Preload("Device").Order("timestamp DESC")
	if err := Paginate(q, limit, offset).Find(&items).Error; err != nil {
		return nil, 0, translate(err)
	}
	return items, total, nil
}

func ListDeviceAlerts(db *gorm.DB, deviceID string, limit, offset int) ([]models.Alert, int64, error) {
	return ListAlerts(db, AlertFilter{DeviceID: &deviceID}, limit, offset)
}

func GetAlert(db *gorm.DB, id uint) (models.Alert, error) {
	var a models.Alert
	err := db.Preload("Device").First(&a, id).Error
	return a, translate(err)
}

func CreateAlert(db *gorm.DB, alert *models.Alert) error {
	return translate(db.Create(alert).Error)
}

func AppendAlertIfNew(db *gorm.DB, alert *models.Alert) (bool, error) {
	res := db.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "event_key"}},
		DoNothing: true,
	}).Create(alert)
	if res.Error != nil {
		return false, translate(res.Error)
	}
	return res.RowsAffected > 0, nil
}

func AcknowledgeAlert(db *gorm.DB, id uint, by string, at time.Time) error {
	res := db.Model(&models.Alert{}).Where("id = ?", id).Updates(map[string]any{
		"acknowledged":    true,
		"acknowledged_at": at,
		"acknowledged_by": by,
	})
	if res.Error != nil {
		return translate(res.Error)
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

func MarkFalsePositive(db *gorm.DB, id uint) error {
	res := db.Model(&models.Alert{}).Where("id = ?", id).Update("is_false_positive", true)
	if res.Error != nil {
		return translate(res.Error)
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}
