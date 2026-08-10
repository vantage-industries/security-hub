package service

import (
	"context"
	"fmt"
	"time"

	"gorm.io/gorm"

	"security-hub/internal/models"
	"security-hub/internal/repository"
)

const (
	PriorityInternetWindow = 5
)

func MaterializeVLANRules(ctx context.Context, db *gorm.DB, vid uint) (int, error) {
	vlan, err := repository.GetVLAN(db, vid)
	if err != nil {
		return 0, fmt.Errorf("load vlan %d: %w", vid, err)
	}

	if err := db.WithContext(ctx).
		Where("scope = ? AND vlan_id = ? AND origin = ?", models.ScopeVLAN, vid, models.OriginProfile).
		Delete(&models.FirewallRule{}).Error; err != nil {
		return 0, fmt.Errorf("clear profile rules for vlan %d: %w", vid, err)
	}

	if vlan.PolicyProfileID == nil {
		return 0, nil
	}

	rules, _, err := repository.ListPolicyRules(db, *vlan.PolicyProfileID)
	if err != nil {
		return 0, fmt.Errorf("load policy rules for profile %d: %w", *vlan.PolicyProfileID, err)
	}

	now := time.Now().UTC()
	for i := range rules {
		fwRule := materializeRule(rules[i], vid, now)
		if err := repository.CreateFirewallRule(db, &fwRule); err != nil {
			return 0, fmt.Errorf("materialize policy rule %d: %w", rules[i].ID, err)
		}
	}
	return len(rules), nil
}

func materializeRule(tmpl models.PolicyRule, vid uint, now time.Time) models.FirewallRule {
	vlanID := vid
	originRef := tmpl.ID

	return models.FirewallRule{
		Scope:     models.ScopeVLAN,
		VLANID:    &vlanID,
		Origin:    models.OriginProfile,
		OriginRef: &originRef,
		Priority:  tmpl.Priority,
		Direction: tmpl.Direction,
		Protocol:  tmpl.Protocol,
		DstZone:   tmpl.DstZone,
		DstPort:   tmpl.DstPort,
		DstDomain: tmpl.DstDomain,
		Action:    tmpl.Action,
		Enabled:   true,
		Comment:   tmpl.Comment,
		CreatedAt: now,
		UpdatedAt: now,
	}
}

// TODO(migrations): promote to a CHECK constraint with versioned migrations.
func ValidateRuleScope(rule models.FirewallRule) error {
	switch rule.Scope {
	case models.ScopeVLAN:
		if rule.VLANID == nil {
			return fmt.Errorf("%w: scope=vlan requires vlan_id", ErrInvalidRule)
		}
		if rule.DeviceID != nil {
			return fmt.Errorf("%w: scope=vlan must not carry device_id", ErrInvalidRule)
		}
	case models.ScopeDevice:
		if rule.DeviceID == nil {
			return fmt.Errorf("%w: scope=device requires device_id", ErrInvalidRule)
		}
		if rule.VLANID != nil {
			return fmt.Errorf("%w: scope=device must not carry vlan_id", ErrInvalidRule)
		}
	default:
		return fmt.Errorf("%w: unknown scope %q", ErrInvalidRule, rule.Scope)
	}

	if !rule.Action.Valid() {
		return fmt.Errorf("%w: unknown action %q", ErrInvalidRule, rule.Action)
	}
	if !rule.Direction.Valid() {
		return fmt.Errorf("%w: unknown direction %q", ErrInvalidRule, rule.Direction)
	}
	if !rule.Origin.Valid() {
		return fmt.Errorf("%w: unknown origin %q", ErrInvalidRule, rule.Origin)
	}
	return nil
}
