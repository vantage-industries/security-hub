package repository

import (
	"errors"
	"time"

	"gorm.io/gorm"

	"security-hub/internal/models"
)

type DNSDomainFilter struct {
	DeviceID  *string
	IsNew     *bool
	IsBlocked *bool
}

func (f DNSDomainFilter) apply(db *gorm.DB) *gorm.DB {
	if f.DeviceID != nil {
		db = db.Where("device_id = ?", *f.DeviceID)
	}
	if f.IsNew != nil {
		db = db.Where("is_new = ?", *f.IsNew)
	}
	if f.IsBlocked != nil {
		db = db.Where("is_blocked = ?", *f.IsBlocked)
	}
	return db
}

func ListDNSDomains(db *gorm.DB, filter DNSDomainFilter, limit, offset int) ([]models.DNSDomain, int64, error) {
	total, err := Count(db, &models.DNSDomain{}, filter.apply)
	if err != nil {
		return nil, 0, err
	}
	var items []models.DNSDomain
	q := db.Scopes(filter.apply).Order("last_seen DESC")
	if err := Paginate(q, limit, offset).Find(&items).Error; err != nil {
		return nil, 0, translate(err)
	}
	return items, total, nil
}

func ListDeviceDomains(db *gorm.DB, deviceID string, limit, offset int) ([]models.DNSDomain, int64, error) {
	return ListDNSDomains(db, DNSDomainFilter{DeviceID: &deviceID}, limit, offset)
}

func GetDNSDomain(db *gorm.DB, id uint) (models.DNSDomain, error) {
	var d models.DNSDomain
	err := db.First(&d, id).Error
	return d, translate(err)
}

func TrustDomain(db *gorm.DB, id uint) error {
	res := db.Model(&models.DNSDomain{}).Where("id = ?", id).Update("is_trusted", true)
	if res.Error != nil {
		return translate(res.Error)
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

func BlockDomain(db *gorm.DB, id uint) error {
	return setDomainBlocked(db, id, true)
}

func UnblockDomain(db *gorm.DB, id uint) error {
	return setDomainBlocked(db, id, false)
}

func setDomainBlocked(db *gorm.DB, id uint, blocked bool) error {
	domain, err := GetDNSDomain(db, id)
	if err != nil {
		return err
	}
	return translate(db.Model(&models.DNSDomain{}).
		Where("domain = ?", domain.Domain).Update("is_blocked", blocked).Error)
}

func BlockedDomainNames(db *gorm.DB) ([]string, error) {
	var names []string
	err := db.Model(&models.DNSDomain{}).Where("is_blocked = ?", true).
		Distinct().Order("domain").Pluck("domain", &names).Error
	return names, translate(err)
}

func RecordDomainQuery(tx *gorm.DB, deviceID, domain string, at time.Time) error {
	var existing models.DNSDomain
	err := tx.Where("device_id = ? AND domain = ?", deviceID, domain).First(&existing).Error
	switch {
	case err == nil:
		updates := map[string]any{"query_count": existing.QueryCount + 1}
		if at.After(existing.LastSeen) {
			updates["last_seen"] = at
		}
		return translate(tx.Model(&models.DNSDomain{}).
			Where("id = ?", existing.ID).Updates(updates).Error)
	case errors.Is(err, gorm.ErrRecordNotFound):
		var blocked int64
		if err := tx.Model(&models.DNSDomain{}).
			Where("domain = ? AND is_blocked = ?", domain, true).Count(&blocked).Error; err != nil {
			return translate(err)
		}
		row := models.DNSDomain{
			DeviceID: deviceID, Domain: domain, QueryCount: 1,
			FirstSeen: at, LastSeen: at, IsNew: true, IsBlocked: blocked > 0,
		}
		return translate(tx.Create(&row).Error)
	default:
		return translate(err)
	}
}

func RecordFingerprint(tx *gorm.DB, deviceID, source, value string, confidence float64, at time.Time) (bool, error) {
	var count int64
	if err := tx.Model(&models.DeviceFingerprint{}).
		Where("device_id = ? AND source = ? AND value = ?", deviceID, source, value).
		Count(&count).Error; err != nil {
		return false, translate(err)
	}
	if count > 0 {
		return false, nil
	}
	row := models.DeviceFingerprint{
		DeviceID: deviceID, Source: source, Value: value,
		Confidence: confidence, ObservedAt: at,
	}
	return true, translate(tx.Create(&row).Error)
}
