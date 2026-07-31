// Package service holds domain logic and state-transition validation.
//
// The rule that shapes this package: reclassification exists exactly once. Onboarding approval,
// user-initiated reclassification and automatic IDS quarantine are the same transition and differ
// only in ClassifiedBy and the audit actor (CLAUDE.md 8). Three copies of it would drift, and the
// one that drifted would be the one that leaves a device in a VLAN whose firewall rules were never
// materialised.
package service

import (
	"context"
	"fmt"
	"time"

	"gorm.io/gorm"

	"security-hub/internal/models"
	"security-hub/internal/repository"
)

// MaterializeVLANRules replaces a VLAN's profile-derived firewall rules with a fresh set rendered
// from its current policy profile.
//
// Only rules with Origin=profile are replaced. Origin=user and Origin=ids_auto rules survive
// untouched, because they represent decisions the preset does not know about: a hand-added
// exception, or an automatic isolation rule that must outlive a reclassification. That distinction
// is the whole reason RuleOrigin exists (CLAUDE.md 1) and what makes the deviation report possible
// (DECISIONS.md A19).
//
// A VLAN with no profile assigned ends up with no profile rules, which is correct rather than an
// error: VLAN 99 is reserved and undeployed, and an operator may legitimately detach a profile.
//
// db must be the caller's transaction handle.
func MaterializeVLANRules(ctx context.Context, db *gorm.DB, vid uint) (int, error) {
	vlan, err := repository.GetVLAN(db, vid)
	if err != nil {
		return 0, fmt.Errorf("load vlan %d: %w", vid, err)
	}

	// Clear the previous generation of profile rules first. Deleting rather than disabling keeps
	// the table from growing without bound on every reclassification, and the audit log carries
	// the history (DECISIONS.md A18).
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

// materializeRule turns one PolicyRule template into an enforced FirewallRule.
//
// OriginRef is the link back to the template, and it is not decoration: it is what lets
// GET /firewall/deviations report a *modified* preset rule field by field rather than only
// "something differs" (DECISIONS.md A19).
//
// DstZone is copied through symbolically rather than resolved to an address here. Resolution
// belongs to the renderer, which knows the current subnet of every VLAN — baking an address in at
// materialisation time would silently go stale the moment a VLAN were renumbered
// (DECISIONS.md A21).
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
		// No ExpiresAt: a profile rule is standing policy. Expiry belongs to timed grants and
		// automatic isolation, which carry Origin=user or ids_auto.
		Enabled:   true,
		Comment:   tmpl.Comment,
		CreatedAt: now,
		UpdatedAt: now,
	}
}

// ValidateRuleScope enforces the invariant CLAUDE.md 5.2 states but the schema cannot yet:
// Scope=vlan requires VLANID, Scope=device requires DeviceID.
//
// SQLite's limited ALTER TABLE support and AutoMigrate's lack of CHECK support keep this in the
// service layer for now (CLAUDE.md 3.3).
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
