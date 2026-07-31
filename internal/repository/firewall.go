package repository

import (
	"time"

	"gorm.io/gorm"

	"security-hub/internal/models"
)

// FirewallRuleFilter narrows GET /firewall/rules to CLAUDE.md 8's query parameters
// (?scope=&origin=&vlan_id=&device_id=). IncludeExpired is DECISIONS.md A20's history switch: set
// it and ListFirewallRules skips the ActiveFirewallRules scope entirely rather than trying to
// approximate "not active" with a second predicate.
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

// ListFirewallRules is the one place GET /firewall/rules, deviation reporting and any other read
// path compose the filter with the canonical "active" predicate. It never writes its own expiry
// condition — ActiveFirewallRules (repository.go) is the single definition, shared with the
// nftables renderer, precisely so a read path can never drift from what is actually enforced
// (DECISIONS.md A20).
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

// GetFirewallRule loads one rule regardless of whether it is currently active — a detail view
// needs to be able to show an expired rule, not just hide it.
func GetFirewallRule(db *gorm.DB, id uint) (models.FirewallRule, error) {
	var r models.FirewallRule
	err := db.First(&r, id).Error
	return r, translate(err)
}

// CreateFirewallRule inserts a rule, whether hand-written (POST /firewall/rules) or materialised
// from a PolicyRule during reclassification (CLAUDE.md 8).
func CreateFirewallRule(db *gorm.DB, rule *models.FirewallRule) error {
	return translate(db.Create(rule).Error)
}

// UpdateFirewallRule persists a rule the caller already loaded and mutated
// (PATCH /firewall/rules/:id).
func UpdateFirewallRule(db *gorm.DB, rule *models.FirewallRule) error {
	return translate(db.Save(rule).Error)
}

// DeleteFirewallRule hard-deletes a rule. Deletion stays hard for FirewallRule — there is no soft
// delete on this model — with the audit log carrying the trail instead (DECISIONS.md A18).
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

// DisableDeviceRules turns off every device-scoped rule for one device. device.go's SoftDelete
// calls this rather than touching firewall_rules itself, so table access for this aggregate stays
// in one file (DECISIONS.md A8).
func DisableDeviceRules(db *gorm.DB, deviceID string) error {
	return translate(db.Model(&models.FirewallRule{}).
		Where("scope = ? AND device_id = ?", models.ScopeDevice, deviceID).
		Update("enabled", false).Error)
}

// ListRenderableRules returns every currently-active rule in priority order, for
// FirewallRenderer.Render to turn into nftables text. It is ListFirewallRules' predicate with no
// filter and no pagination — the renderer needs the whole active set, not a page of it.
func ListRenderableRules(db *gorm.DB, now time.Time) ([]models.FirewallRule, error) {
	var items []models.FirewallRule
	err := db.Scopes(ActiveFirewallRules(now)).Order("priority ASC").Find(&items).Error
	return items, translate(err)
}

// CreateFirewallGeneration records one applied ruleset (DECISIONS.md A13), so Rollback has a
// target and GET /system/status can report the last applied generation.
func CreateFirewallGeneration(db *gorm.DB, gen *models.FirewallGeneration) error {
	return translate(db.Create(gen).Error)
}

// GetFirewallGeneration loads one generation by its number, for POST /firewall/rollback.
func GetFirewallGeneration(db *gorm.DB, generation int) (models.FirewallGeneration, error) {
	var g models.FirewallGeneration
	err := db.Where("generation = ?", generation).First(&g).Error
	return g, translate(err)
}

// GetLatestFirewallGeneration returns the most recently applied generation, for GET
// /system/status's last_generation/applied_at fields.
func GetLatestFirewallGeneration(db *gorm.DB) (models.FirewallGeneration, error) {
	var g models.FirewallGeneration
	err := db.Order("generation DESC").First(&g).Error
	return g, translate(err)
}
