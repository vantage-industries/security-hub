package repository

import (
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
	res := db.Model(&models.DNSDomain{}).Where("id = ?", id).Update("is_blocked", true)
	if res.Error != nil {
		return translate(res.Error)
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

func UnblockDomain(db *gorm.DB, id uint) error {
	res := db.Model(&models.DNSDomain{}).Where("id = ?", id).Update("is_blocked", false)
	if res.Error != nil {
		return translate(res.Error)
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}
