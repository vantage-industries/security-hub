package repository

import (
	"errors"

	"gorm.io/gorm"

	"security-hub/internal/models"
)

func LookupOUIVendorByMAC(db *gorm.DB, mac string) (models.OUIVendor, error) {
	for _, bits := range models.OUIPrefixLengths {
		hexChars := bits / 4
		if len(mac) < hexChars {
			continue
		}

		var v models.OUIVendor
		err := db.Where("prefix = ? AND prefix_len = ?", mac[:hexChars], bits).First(&v).Error
		if err == nil {
			return v, nil
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return models.OUIVendor{}, translate(err)
		}
	}
	return models.OUIVendor{}, ErrNotFound
}

func ListOUIVendors(db *gorm.DB) ([]models.OUIVendor, int64, error) {
	total, err := Count(db, &models.OUIVendor{})
	if err != nil {
		return nil, 0, err
	}
	var items []models.OUIVendor
	err = db.Order("prefix_len DESC, prefix ASC").Find(&items).Error
	return items, total, translate(err)
}
