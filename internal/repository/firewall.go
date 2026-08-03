package repository

import (
	"time"

	"gorm.io/gorm"

	"security-hub/internal/models"
)

type FirewallRuleFilter struct {
	Scope          *models.RuleScope
	Origin         *models.RuleOrigin
	VLANID         *uint
	DeviceID       *string
	IncludeExpired bool
}

func (f FirewallRuleFilter) apply(db *gorm.DB) *gorm.DB {
	if f.Scope != nil {
		db = db.Where("scope = ?", *f.Scope)
	}
	if f.Origin != nil {
		db = db.Where("origin = ?", *f.Origin)
	}
	if f.VLANID != nil {
		db = db.Where("vlan_id = ?", *f.VLANID)
	}
	if f.DeviceID != nil {
		db = db.Where("device_id = ?", *f.DeviceID)
	}
	return db
}

func ListFirewallRules(db *gorm.DB, filter FirewallRuleFilter, now time.Time, limit, offset int) ([]models.FirewallRule, int64, error) {
	scopes := []func(*gorm.DB) *gorm.DB{filter.apply}
	if !filter.IncludeExpired {
		scopes = append(scopes, ActiveFirewallRules(now))
	}

	total, err := Count(db, &models.FirewallRule{}, scopes...)
	if err != nil {
		return nil, 0, err
	}

	var items []models.FirewallRule
	q := db.Scopes(scopes...).Order("priority ASC")
	if err := Paginate(q, limit, offset).Find(&items).Error; err != nil {
		return nil, 0, translate(err)
	}
	return items, total, nil
}

func GetFirewallRule(db *gorm.DB, id uint) (models.FirewallRule, error) {
	var r models.FirewallRule
	err := db.First(&r, id).Error
	return r, translate(err)
}

func CreateFirewallRule(db *gorm.DB, rule *models.FirewallRule) error {
	return translate(db.Create(rule).Error)
}

func UpdateFirewallRule(db *gorm.DB, rule *models.FirewallRule) error {
	return translate(db.Save(rule).Error)
}

func DeleteFirewallRule(db *gorm.DB, id uint) error {
	res := db.Delete(&models.FirewallRule{}, id)
	if res.Error != nil {
		return translate(res.Error)
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

func DisableDeviceRules(db *gorm.DB, deviceID string) error {
	return translate(db.Model(&models.FirewallRule{}).
		Where("scope = ? AND device_id = ?", models.ScopeDevice, deviceID).
		Update("enabled", false).Error)
}

func ListRenderableRules(db *gorm.DB, now time.Time) ([]models.FirewallRule, error) {
	var items []models.FirewallRule
	err := db.Scopes(ActiveFirewallRules(now)).Order("priority ASC").Find(&items).Error
	return items, translate(err)
}

func CreateFirewallGeneration(db *gorm.DB, gen *models.FirewallGeneration) error {
	return translate(db.Create(gen).Error)
}

func GetFirewallGeneration(db *gorm.DB, generation int) (models.FirewallGeneration, error) {
	var g models.FirewallGeneration
	err := db.Where("generation = ?", generation).First(&g).Error
	return g, translate(err)
}

func GetLatestFirewallGeneration(db *gorm.DB) (models.FirewallGeneration, error) {
	var g models.FirewallGeneration
	err := db.Order("generation DESC").First(&g).Error
	return g, translate(err)
}
