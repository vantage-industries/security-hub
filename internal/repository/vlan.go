package repository

import (
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"security-hub/internal/models"
)

func ListVLANs(db *gorm.DB) ([]models.VLAN, int64, error) {
	total, err := Count(db, &models.VLAN{})
	if err != nil {
		return nil, 0, err
	}
	var items []models.VLAN
	err = db.Preload("PolicyProfile").Order("vid ASC").Find(&items).Error
	return items, total, translate(err)
}

func GetVLAN(db *gorm.DB, vid uint) (models.VLAN, error) {
	var v models.VLAN
	err := db.Preload("PolicyProfile").First(&v, vid).Error
	return v, translate(err)
}

func UpdateVLAN(db *gorm.DB, vlan *models.VLAN) error {
	return translate(db.Omit(clause.Associations).Save(vlan).Error)
}

func ListDevicesByVLAN(db *gorm.DB, vid uint, limit, offset int) ([]models.Device, int64, error) {
	return ListDevices(db, DeviceFilter{VLANID: &vid}, limit, offset)
}
