package repository

import (
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"security-hub/internal/models"
)

// ListVLANs returns every VLAN row, deployed or not — the UI needs VLAN 99 visible (as reserved)
// even though no device may ever be classified into it (CLAUDE.md 1, DECISIONS.md A7).
func ListVLANs(db *gorm.DB) ([]models.VLAN, int64, error) {
	total, err := Count(db, &models.VLAN{})
	if err != nil {
		return nil, 0, err
	}
	var items []models.VLAN
	err = db.Preload("PolicyProfile").Order("vid ASC").Find(&items).Error
	return items, total, translate(err)
}

// GetVLAN loads one VLAN by its VID. VID is the primary key, so passing it straight to First lets
// GORM resolve the primary-key condition itself rather than this package guessing the column
// name a struct field maps to.
func GetVLAN(db *gorm.DB, vid uint) (models.VLAN, error) {
	var v models.VLAN
	err := db.Preload("PolicyProfile").First(&v, vid).Error
	return v, translate(err)
}

// UpdateVLAN persists a VLAN the caller already loaded and mutated
// (PATCH /vlans/:vid touches DisplayName, ClientIsolation and PolicyProfileID).
//
// Associations are omitted for the same reason as UpdateDevice, and it bites harder here: GetVLAN
// preloads PolicyProfile, and PATCH /vlans/:vid exists precisely to change PolicyProfileID. A plain
// Save would write policy_profile_id back from the stale loaded profile, so the one field the
// endpoint is for would appear to change and then silently revert.
func UpdateVLAN(db *gorm.DB, vlan *models.VLAN) error {
	return translate(db.Omit(clause.Associations).Save(vlan).Error)
}

// ListDevicesByVLAN backs GET /vlans/:vid/devices. It is a thin wrapper over ListDevices so the
// filtering logic — and its N+1-avoiding Preloads — exists in exactly one place.
func ListDevicesByVLAN(db *gorm.DB, vid uint, limit, offset int) ([]models.Device, int64, error) {
	return ListDevices(db, DeviceFilter{VLANID: &vid}, limit, offset)
}
