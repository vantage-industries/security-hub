package repository

import (
	"gorm.io/gorm"

	"security-hub/internal/models"
)

// GetWiFiSettings loads the singleton row (DECISIONS.md A32). The seed creates it at ID=1 on a
// fresh database specifically so this never 404s once startup has run.
func GetWiFiSettings(db *gorm.DB) (models.WiFiSettings, error) {
	var s models.WiFiSettings
	err := db.First(&s, models.WiFiSettingsID).Error
	return s, translate(err)
}

// UpdateWiFiSettings persists the singleton the caller already loaded and mutated
// (PATCH /wifi/settings always targets ID=1).
func UpdateWiFiSettings(db *gorm.DB, settings *models.WiFiSettings) error {
	settings.ID = models.WiFiSettingsID
	return translate(db.Save(settings).Error)
}
