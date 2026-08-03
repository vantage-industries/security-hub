package repository

import (
	"time"

	"gorm.io/gorm"

	"security-hub/internal/models"
)

func CreateSetupToken(db *gorm.DB, token *models.SetupToken) error {
	return translate(db.Create(token).Error)
}

func GetSetupTokenByHash(db *gorm.DB, tokenHash string) (models.SetupToken, error) {
	var t models.SetupToken
	err := db.Where("token_hash = ?", tokenHash).First(&t).Error
	return t, translate(err)
}

func InvalidateUnconsumedSetupTokens(db *gorm.DB, at time.Time) error {
	return translate(db.Model(&models.SetupToken{}).
		Where("consumed_at IS NULL").
		Update("expires_at", at).Error)
}

func ConsumeSetupToken(db *gorm.DB, id uint, at time.Time) error {
	res := db.Model(&models.SetupToken{}).
		Where("id = ? AND consumed_at IS NULL", id).
		Update("consumed_at", at)
	if res.Error != nil {
		return translate(res.Error)
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}
