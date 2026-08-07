package repository

import (
	"time"

	"gorm.io/gorm"

	"security-hub/internal/models"
	"security-hub/internal/system"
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

// ensureFirewallState creates the convergence singleton if missing. On first creation both
// counters start at the highest recorded FirewallGeneration (0 on a fresh database), so a
// database written before the reconciler existed does not boot into fake drift and the next
// desired generation never collides with firewall_generations' unique index.
//
// Both lookups use Find rather than First: an absent row is the expected first-run state, and
// First would report it as ErrRecordNotFound, which the GORM logger prints as an error on every
// fresh boot.
func ensureFirewallState(db *gorm.DB) (models.FirewallState, error) {
	var state models.FirewallState
	if err := db.Limit(1).Find(&state, models.FirewallStateID).Error; err != nil {
		return state, translate(err)
	}
	if state.ID != 0 {
		return state, nil
	}

	var latest models.FirewallGeneration
	if err := db.Order("generation DESC").Limit(1).Find(&latest).Error; err != nil {
		return state, translate(err)
	}
	state = models.FirewallState{
		ID:                models.FirewallStateID,
		DesiredGeneration: latest.Generation,
		AppliedGeneration: latest.Generation,
	}
	if err := db.Create(&state).Error; err != nil {
		return state, translate(err)
	}
	return state, nil
}

func GetFirewallState(db *gorm.DB) (models.FirewallState, error) {
	return ensureFirewallState(db)
}

// BumpDesiredFirewallGeneration runs inside an intent transaction: it increments the desired
// generation and clears any rollback hold. A rolled-back transaction rolls the bump back with
// everything else — intent that never committed is never reconciled.
func BumpDesiredFirewallGeneration(tx *gorm.DB) (int, error) {
	state, err := ensureFirewallState(tx)
	if err != nil {
		return 0, err
	}
	state.DesiredGeneration++
	state.RollbackHold = false
	if err := tx.Model(&models.FirewallState{ID: models.FirewallStateID}).
		Updates(map[string]any{
			"desired_generation": state.DesiredGeneration,
			"rollback_hold":      false,
		}).Error; err != nil {
		return 0, translate(err)
	}
	return state.DesiredGeneration, nil
}

// MarkFirewallApplied records a successful convergence to gen.
func MarkFirewallApplied(db *gorm.DB, gen int, at time.Time) error {
	if _, err := ensureFirewallState(db); err != nil {
		return err
	}
	return translate(db.Model(&models.FirewallState{ID: models.FirewallStateID}).
		Updates(map[string]any{
			"applied_generation": gen,
			"last_applied_at":    at,
			"last_attempt_at":    at,
			"last_error":         "",
			"last_error_at":      nil,
		}).Error)
}

// MarkFirewallAttemptFailed records a failed convergence attempt; the applied generation is
// deliberately untouched — the kernel still runs whatever was last applied.
func MarkFirewallAttemptFailed(db *gorm.DB, at time.Time, msg string) error {
	if _, err := ensureFirewallState(db); err != nil {
		return err
	}
	return translate(db.Model(&models.FirewallState{ID: models.FirewallStateID}).
		Updates(map[string]any{
			"last_attempt_at": at,
			"last_error":      msg,
			"last_error_at":   at,
		}).Error)
}

// MarkFirewallRolledBack pins the applied generation to gen and sets the hold that keeps the
// reconciler from immediately re-applying head.
func MarkFirewallRolledBack(db *gorm.DB, gen int, at time.Time) error {
	if _, err := ensureFirewallState(db); err != nil {
		return err
	}
	return translate(db.Model(&models.FirewallState{ID: models.FirewallStateID}).
		Updates(map[string]any{
			"applied_generation": gen,
			"rollback_hold":      true,
			"last_applied_at":    at,
			"last_attempt_at":    at,
			"last_error":         "",
			"last_error_at":      nil,
		}).Error)
}

// InternetWindow is one timed grant as the database understands it: an address in a segment,
// with a deadline. The kernel holds the countdown; this is what it is a countdown toward.
type InternetWindow struct {
	VLANID    uint
	IPAddress string
	ExpiresAt time.Time
}

// ActiveInternetWindows returns every unexpired timed-access rule joined to the segment its
// device currently sits in.
//
// The VLAN comes from the device's current lease rather than from the rule, because a rule
// carries the address it was written for and a device that has since been reclassified holds a
// different one. Joining through the lease means a reclassified device's stale window converges
// away instead of lingering in a segment it has left.
func ActiveInternetWindows(db *gorm.DB, now time.Time) ([]InternetWindow, error) {
	var out []InternetWindow
	err := db.Model(&models.FirewallRule{}).
		Select("leases.vlan_id as vlan_id, firewall_rules.dst_ip as ip_address, firewall_rules.expires_at as expires_at").
		Joins("JOIN ip_leases leases ON leases.device_id = firewall_rules.device_id AND leases.is_current = 1").
		Where("firewall_rules.scope = ? AND firewall_rules.enabled = ?", models.ScopeDevice, true).
		Where("firewall_rules.expires_at IS NOT NULL AND firewall_rules.expires_at > ?", now).
		Where("firewall_rules.dst_ip <> '' AND firewall_rules.dst_ip = leases.ip_address").
		Order("ip_address asc").
		Scan(&out).Error
	return out, translate(err)
}

// StaticReservations returns every current lease marked static — the desired contents of
// dnsmasq's reservation file. The device's display name rides along as the hostname, which is
// what makes a reserved device resolvable by name on the LAN.
func StaticReservations(db *gorm.DB) ([]system.Reservation, error) {
	var out []system.Reservation
	err := db.Model(&models.IPLease{}).
		Select("ip_leases.mac as mac, ip_leases.ip_address as ip_address, "+
			"ip_leases.vlan_id as vlan_id, devices.display_name as hostname").
		Joins("JOIN devices ON devices.id = ip_leases.device_id AND devices.deleted_at IS NULL").
		Where("ip_leases.is_static = ? AND ip_leases.is_current = ?", true, true).
		Where("ip_leases.mac <> ''").
		Order("mac asc").
		Scan(&out).Error
	return out, translate(err)
}

// PSKAssignment is one row of the desired hostapd mapping: which VLAN each live PSK steers to.
type PSKAssignment struct {
	PSKID  string
	VLANID uint
}

// ListPSKAssignments returns the entire desired wpa_psk_file content — every active device
// holding a PSK — which is what the reconciler converges hostapd toward.
func ListPSKAssignments(db *gorm.DB) ([]PSKAssignment, error) {
	var out []PSKAssignment
	err := db.Model(&models.Device{}).
		Select("psk_id as psk_id, vlan_id as vlan_id").
		Where("psk_id IS NOT NULL AND is_active = ?", true).
		Order("psk_id asc").
		Scan(&out).Error
	return out, translate(err)
}
