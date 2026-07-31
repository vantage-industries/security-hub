package repository

import (
	"gorm.io/gorm"

	"security-hub/internal/models"
)

// ListPolicyProfiles returns every profile, built-in or not. Rules are not preloaded here — they
// have their own route (GET /policy-profiles/:id/rules) and a profile list view has no use for
// them, so preloading would just be wasted work on every request.
func ListPolicyProfiles(db *gorm.DB) ([]models.PolicyProfile, int64, error) {
	total, err := Count(db, &models.PolicyProfile{})
	if err != nil {
		return nil, 0, err
	}
	var items []models.PolicyProfile
	err = db.Order("name ASC").Find(&items).Error
	return items, total, translate(err)
}

// GetPolicyProfile loads one profile without its rules; see ListPolicyRules for those.
func GetPolicyProfile(db *gorm.DB, id uint) (models.PolicyProfile, error) {
	var p models.PolicyProfile
	err := db.First(&p, id).Error
	return p, translate(err)
}

// GetPolicyProfileByName resolves a profile by its stable machine key, e.g. when materialising a
// VLAN's rules from the DECISIONS.md A34 VID-to-profile mapping.
func GetPolicyProfileByName(db *gorm.DB, name string) (models.PolicyProfile, error) {
	var p models.PolicyProfile
	err := db.Where("name = ?", name).First(&p).Error
	return p, translate(err)
}

// ListPolicyRules backs GET /policy-profiles/:id/rules, in materialisation priority order.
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
