package repository

import (
	"gorm.io/gorm"

	"security-hub/internal/models"
)

// DNSDomainFilter narrows GET /dns/domains to CLAUDE.md 8's query parameters
// (?device_id=&is_new=&blocked=).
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

// ListDNSDomains returns the page of domains matching filter plus the unpaginated total, most
// recently seen first.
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

// ListDeviceDomains backs GET /devices/:id/domains.
func ListDeviceDomains(db *gorm.DB, deviceID string, limit, offset int) ([]models.DNSDomain, int64, error) {
	return ListDNSDomains(db, DNSDomainFilter{DeviceID: &deviceID}, limit, offset)
}

// GetDNSDomain loads one domain row.
func GetDNSDomain(db *gorm.DB, id uint) (models.DNSDomain, error) {
	var d models.DNSDomain
	err := db.First(&d, id).Error
	return d, translate(err)
}

// TrustDomain backs POST /dns/domains/:id/trust.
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

// BlockDomain backs POST /dns/domains/:id/block.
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

// UnblockDomain backs DELETE /dns/domains/:id/block.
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
