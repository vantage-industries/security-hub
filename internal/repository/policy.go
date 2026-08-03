package repository

import (
	"gorm.io/gorm"

	"security-hub/internal/models"
)

func ListPolicyProfiles(db *gorm.DB) ([]models.PolicyProfile, int64, error) {
	total, err := Count(db, &models.PolicyProfile{})
	if err != nil {
		return nil, 0, err
	}
	var items []models.PolicyProfile
	err = db.Order("name ASC").Find(&items).Error
	return items, total, translate(err)
}

func GetPolicyProfile(db *gorm.DB, id uint) (models.PolicyProfile, error) {
	var p models.PolicyProfile
	err := db.First(&p, id).Error
	return p, translate(err)
}

func GetPolicyProfileByName(db *gorm.DB, name string) (models.PolicyProfile, error) {
	var p models.PolicyProfile
	err := db.Where("name = ?", name).First(&p).Error
	return p, translate(err)
}

func ListPolicyRules(db *gorm.DB, profileID uint) ([]models.PolicyRule, int64, error) {
	scope := func(db *gorm.DB) *gorm.DB { return db.Where("profile_id = ?", profileID) }
	total, err := Count(db, &models.PolicyRule{}, scope)
	if err != nil {
		return nil, 0, err
	}
	var items []models.PolicyRule
	err = db.Scopes(scope).Order("priority ASC").Find(&items).Error
	return items, total, translate(err)
}
