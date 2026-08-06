package service

import (
	"context"
	"errors"
	"fmt"
	"time"

	"gorm.io/gorm"

	"security-hub/internal/auth"
	"security-hub/internal/database"
	"security-hub/internal/models"
	"security-hub/internal/repository"
)

type FirewallService struct {
	deps Deps
	rec  *FirewallReconciler
}

func NewFirewallService(deps Deps, rec *FirewallReconciler) *FirewallService {
	return &FirewallService{deps: deps, rec: rec}
}

var (
	ErrRuleNotFound       = errors.New("firewall rule not found")
	ErrGenerationNotFound = errors.New("firewall generation not found")
	ErrProfileRuleEdit    = errors.New("profile-derived rules are managed by their policy profile")
)

func (s *FirewallService) List(ctx context.Context, filter repository.FirewallRuleFilter, limit, offset int) ([]models.FirewallRule, int64, error) {
	return repository.ListFirewallRules(s.deps.DB.WithContext(ctx), filter, nowUTC(), limit, offset)
}

func (s *FirewallService) Get(ctx context.Context, id uint) (models.FirewallRule, error) {
	rule, err := repository.GetFirewallRule(s.deps.DB.WithContext(ctx), id)
	if err != nil {
		return models.FirewallRule{}, translateNotFound(err, ErrRuleNotFound)
	}
	return rule, nil
}

func (s *FirewallService) Create(ctx context.Context, rule models.FirewallRule, actor auth.Actor) (models.FirewallRule, error) {
	rule.Origin = models.OriginUser
	rule.OriginRef = nil
	rule.CreatedAt, rule.UpdatedAt = nowUTC(), nowUTC()

	if err := ValidateRuleScope(rule); err != nil {
		return models.FirewallRule{}, err
	}

	err := database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		if err := s.assertScopeTargetExists(tx, rule); err != nil {
			return err
		}
		if err := repository.CreateFirewallRule(tx, &rule); err != nil {
			return fmt.Errorf("create rule: %w", err)
		}
		return s.auditRule(txCtx, tx, actor, "firewall.rule_create", rule.ID, nil, ruleFields(rule))
	})
	return rule, err
}

type UpdateRuleRequest struct {
	Priority  *int
	Direction *models.Direction
	Protocol  *string
	DstZone   *string
	DstIP     *string
	DstPort   **int
	DstDomain *string
	Action    *models.RuleAction
	Enabled   *bool
	Comment   *string
	ExpiresAt **time.Time
}

func (s *FirewallService) Update(ctx context.Context, id uint, req UpdateRuleRequest, actor auth.Actor) (models.FirewallRule, error) {
	var updated models.FirewallRule

	err := database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		rule, err := repository.GetFirewallRule(tx, id)
		if err != nil {
			return translateNotFound(err, ErrRuleNotFound)
		}
		if rule.Origin == models.OriginProfile {
			return ErrProfileRuleEdit
		}
		before := ruleFields(rule)

		applyRuleUpdate(&rule, req)
		rule.UpdatedAt = nowUTC()
		if err := ValidateRuleScope(rule); err != nil {
			return err
		}
		if err := repository.UpdateFirewallRule(tx, &rule); err != nil {
			return fmt.Errorf("update rule: %w", err)
		}
		updated = rule

		return s.auditRule(txCtx, tx, actor, "firewall.rule_update", id, before, ruleFields(rule))
	})
	return updated, err
}

func applyRuleUpdate(rule *models.FirewallRule, req UpdateRuleRequest) {
	if req.Priority != nil {
		rule.Priority = *req.Priority
	}
	if req.Direction != nil {
		rule.Direction = *req.Direction
	}
	if req.Protocol != nil {
		rule.Protocol = *req.Protocol
	}
	if req.DstZone != nil {
		rule.DstZone = *req.DstZone
	}
	if req.DstIP != nil {
		rule.DstIP = *req.DstIP
	}
	if req.DstPort != nil {
		rule.DstPort = *req.DstPort
	}
	if req.ExpiresAt != nil {
		rule.ExpiresAt = *req.ExpiresAt
	}
	if req.DstDomain != nil {
		rule.DstDomain = *req.DstDomain
	}
	if req.Action != nil {
		rule.Action = *req.Action
	}
	if req.Enabled != nil {
		rule.Enabled = *req.Enabled
	}
	if req.Comment != nil {
		rule.Comment = *req.Comment
	}
}

func (s *FirewallService) Delete(ctx context.Context, id uint, actor auth.Actor) error {
	return database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		rule, err := repository.GetFirewallRule(tx, id)
		if err != nil {
			return translateNotFound(err, ErrRuleNotFound)
		}
		if rule.Origin == models.OriginProfile {
			return ErrProfileRuleEdit
		}
		if err := repository.DeleteFirewallRule(tx, id); err != nil {
			return translateNotFound(err, ErrRuleNotFound)
		}
		return s.auditRule(txCtx, tx, actor, "firewall.rule_delete", id, ruleFields(rule), nil)
	})
}

func (s *FirewallService) Preview(ctx context.Context) (string, error) {
	return s.deps.Firewall.Render(ctx)
}

// FirewallSyncStatus is the convergence picture for GET /firewall/status: how far the applied
// ruleset trails the desired one, and why, when it does.
type FirewallSyncStatus struct {
	DesiredGeneration int
	AppliedGeneration int
	InSync            bool
	RollbackHold      bool
	LastAppliedAt     *time.Time
	LastAttemptAt     *time.Time
	LastError         string
	LastErrorAt       *time.Time
}

func (s *FirewallService) Status(ctx context.Context) (FirewallSyncStatus, error) {
	state, err := repository.GetFirewallState(s.deps.DB.WithContext(ctx))
	if err != nil {
		return FirewallSyncStatus{}, fmt.Errorf("load firewall state: %w", err)
	}
	return FirewallSyncStatus{
		DesiredGeneration: state.DesiredGeneration,
		AppliedGeneration: state.AppliedGeneration,
		InSync:            state.InSync(),
		RollbackHold:      state.RollbackHold,
		LastAppliedAt:     state.LastAppliedAt,
		LastAttemptAt:     state.LastAttemptAt,
		LastError:         state.LastError,
		LastErrorAt:       state.LastErrorAt,
	}, nil
}

// ApplyOutcome is what POST /firewall/apply returns: the desired generation the intent
// recorded, and how far the reconciler got within the wait window.
type ApplyOutcome struct {
	Generation int
	Sync       SyncOutcome
}

func (s *FirewallService) Apply(ctx context.Context, actor auth.Actor) (ApplyOutcome, error) {
	var out ApplyOutcome

	err := database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		gen, err := repository.BumpDesiredFirewallGeneration(tx)
		if err != nil {
			return fmt.Errorf("bump desired firewall generation: %w", err)
		}
		out.Generation = gen

		details, err := auth.CanonicalJSON(map[string]any{"desired_generation": gen})
		if err != nil {
			return err
		}
		_, err = s.deps.Audit.Append(txCtx, tx, auth.Entry{
			Action: "firewall.apply", ResourceType: "firewall_rule", ResourceID: fmt.Sprint(gen),
			Result: models.AuditSuccess, Details: details,
		}.WithActor(actor))
		return err
	})
	if err != nil {
		return ApplyOutcome{}, err
	}

	s.rec.Kick()
	waitCtx, cancel := context.WithTimeout(ctx, s.rec.cfg.Wait)
	out.Sync = s.rec.AwaitApplied(waitCtx, out.Generation)
	cancel()
	return out, nil
}

// Rollback verifies the generation, performs the kernel-side replay outside any transaction
// (the system call must never hold the single database connection), and audits the outcome —
// including failure, which is precisely the case an investigator will ask about.
func (s *FirewallService) Rollback(ctx context.Context, generation int, actor auth.Actor) error {
	if _, err := repository.GetFirewallGeneration(s.deps.DB.WithContext(ctx), generation); err != nil {
		return translateNotFound(err, ErrGenerationNotFound)
	}

	rollbackErr := s.rec.Rollback(ctx, generation)

	result := models.AuditSuccess
	detailFields := map[string]any{"generation": generation}
	if rollbackErr != nil {
		result = models.AuditFailure
		detailFields["error"] = rollbackErr.Error()
	}
	details, err := auth.CanonicalJSON(detailFields)
	if err != nil {
		return err
	}
	auditErr := database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		_, err := s.deps.Audit.Append(txCtx, tx, auth.Entry{
			Action: "firewall.rollback", ResourceType: "firewall_rule", ResourceID: fmt.Sprint(generation),
			Result: result, Details: details,
		}.WithActor(actor))
		return err
	})
	if rollbackErr != nil {
		return fmt.Errorf("rollback ruleset: %w", rollbackErr)
	}
	return auditErr
}

type ModifiedRule struct {
	Rule          models.FirewallRule
	PolicyRule    models.PolicyRule
	ChangedFields []string
}

type RemovedRule struct {
	PolicyRule models.PolicyRule
	VLANID     uint
}
type Deviations struct {
	Added    []models.FirewallRule
	Modified []ModifiedRule
	Removed  []RemovedRule
}

func (d Deviations) Total() int { return len(d.Added) + len(d.Modified) + len(d.Removed) }

func (s *FirewallService) Deviations(ctx context.Context) (Deviations, error) {
	db := s.deps.DB.WithContext(ctx)
	var result Deviations

	active, err := repository.ListRenderableRules(db, nowUTC())
	if err != nil {
		return result, fmt.Errorf("load active rules: %w", err)
	}

	for _, rule := range active {
		if rule.Origin == models.OriginUser || rule.Origin == models.OriginIDSAuto {
			result.Added = append(result.Added, rule)
		}
	}

	vlans, _, err := repository.ListVLANs(db)
	if err != nil {
		return result, fmt.Errorf("load vlans: %w", err)
	}

	enforced := make(map[uint]models.FirewallRule, len(active))
	for _, rule := range active {
		if rule.Origin == models.OriginProfile && rule.OriginRef != nil {
			enforced[*rule.OriginRef] = rule
		}
	}

	for _, vlan := range vlans {
		if !vlan.IsDeployed || vlan.PolicyProfileID == nil {
			continue
		}
		templates, _, err := repository.ListPolicyRules(db, *vlan.PolicyProfileID)
		if err != nil {
			return result, fmt.Errorf("load policy rules for vlan %d: %w", vlan.VID, err)
		}
		for _, tmpl := range templates {
			rule, ok := enforced[tmpl.ID]
			if !ok {
				result.Removed = append(result.Removed, RemovedRule{PolicyRule: tmpl, VLANID: vlan.VID})
				continue
			}
			if changed := diffRuleAgainstTemplate(rule, tmpl); len(changed) > 0 {
				result.Modified = append(result.Modified, ModifiedRule{
					Rule: rule, PolicyRule: tmpl, ChangedFields: changed,
				})
			}
		}
	}
	return result, nil
}

func diffRuleAgainstTemplate(rule models.FirewallRule, tmpl models.PolicyRule) []string {
	var changed []string
	if rule.Priority != tmpl.Priority {
		changed = append(changed, "priority")
	}
	if rule.Direction != tmpl.Direction {
		changed = append(changed, "direction")
	}
	if rule.Protocol != tmpl.Protocol {
		changed = append(changed, "protocol")
	}
	if rule.DstZone != tmpl.DstZone {
		changed = append(changed, "dst_zone")
	}
	if rule.DstDomain != tmpl.DstDomain {
		changed = append(changed, "dst_domain")
	}
	if rule.Action != tmpl.Action {
		changed = append(changed, "action")
	}
	if !equalIntPtr(rule.DstPort, tmpl.DstPort) {
		changed = append(changed, "dst_port")
	}
	if !rule.Enabled {
		changed = append(changed, "enabled")
	}
	return changed
}

func equalIntPtr(a, b *int) bool {
	switch {
	case a == nil && b == nil:
		return true
	case a == nil || b == nil:
		return false
	default:
		return *a == *b
	}
}

func (s *FirewallService) assertScopeTargetExists(tx *gorm.DB, rule models.FirewallRule) error {
	switch rule.Scope {
	case models.ScopeVLAN:
		if _, err := repository.GetVLAN(tx, *rule.VLANID); err != nil {
			return translateNotFound(err, ErrVLANNotFound)
		}
	case models.ScopeDevice:
		if _, err := repository.GetDevice(tx, *rule.DeviceID); err != nil {
			return translateNotFound(err, ErrDeviceNotFound)
		}
	}
	return nil
}

func ruleFields(rule models.FirewallRule) map[string]any {
	fields := map[string]any{
		"scope": string(rule.Scope), "origin": string(rule.Origin),
		"priority": rule.Priority, "direction": string(rule.Direction),
		"protocol": rule.Protocol, "dst_zone": rule.DstZone, "dst_ip": rule.DstIP,
		"dst_domain": rule.DstDomain, "action": string(rule.Action), "enabled": rule.Enabled,
	}
	if rule.VLANID != nil {
		fields["vlan_id"] = *rule.VLANID
	}
	if rule.DeviceID != nil {
		fields["device_id"] = *rule.DeviceID
	}
	if rule.DstPort != nil {
		fields["dst_port"] = *rule.DstPort
	}
	if rule.ExpiresAt != nil {
		fields["expires_at"] = rule.ExpiresAt.Format(time.RFC3339)
	}
	return fields
}

func (s *FirewallService) auditRule(ctx context.Context, tx *gorm.DB, actor auth.Actor, action string, id uint, before, after map[string]any) error {
	details, err := auth.CanonicalJSON(map[string]any{
		"changes": auth.DiffMap("firewall_rule", before, after),
	})
	if err != nil {
		return err
	}
	_, err = s.deps.Audit.Append(ctx, tx, auth.Entry{
		Action: action, ResourceType: "firewall_rule", ResourceID: fmt.Sprint(id),
		Result: models.AuditSuccess, Details: details,
	}.WithActor(actor))
	return err
}
