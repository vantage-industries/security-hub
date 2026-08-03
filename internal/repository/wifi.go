package repository

import (
	"gorm.io/gorm"

	"security-hub/internal/models"
)

func GetWiFiSettings(db *gorm.DB) (models.WiFiSettings, error) {
	var s models.WiFiSettings
	err := db.First(&s, models.WiFiSettingsID).Error
	return s, translate(err)
}

func UpdateWiFiSettings(db *gorm.DB, settings *models.WiFiSettings) error {
	settings.ID = models.WiFiSettingsID
	return translate(db.Save(settings).Error)
}
