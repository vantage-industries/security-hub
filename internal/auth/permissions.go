// Package auth implements identification, authentication, authorization and accountability.
//
// This layer is fully implemented, not stubbed: it is a security product, and its own access
// control is part of the product rather than scaffolding (CLAUDE.md 6).
//
// Nothing here may carry a TODO(system) marker. OS and hardware concerns reach this package only
// through system.SecretProvider, which is what keeps CLAUDE.md 13.13 satisfiable
// (DECISIONS.md A17).
package auth

import (
	"fmt"
	"sort"

	"security-hub/internal/models"
)

// Permission is a single authorization capability.
//
// Permissions are constants and the role mapping below is held in code, versioned with the source
// rather than mutable at runtime (CLAUDE.md 6.3). The mapping is exposed read-only through
// GET /roles so the UI can hide controls the user cannot use — but that copy is for rendering
// only. The server always re-checks; a client-visible permission list is never authority.
type Permission string

const (
	PermDeviceRead      Permission = "device:read"
	PermDeviceUpdate    Permission = "device:update"
	PermDeviceClassify  Permission = "device:classify"
	PermDeviceDelete    Permission = "device:delete"
	PermDevicePSKRotate Permission = "device:psk:rotate"
	PermDevicePSKRevoke Permission = "device:psk:revoke"
	PermDeviceStaticIP  Permission = "device:static_ip:manage"
	PermInternetWindow  Permission = "device:internet_window:grant"

	PermOnboardingRead   Permission = "onboarding:read"
	PermOnboardingDecide Permission = "onboarding:decide"

	PermVLANRead   Permission = "vlan:read"
	PermVLANUpdate Permission = "vlan:update"

	PermPolicyRead   Permission = "policy:read"
	PermPolicyUpdate Permission = "policy:update"

	PermFirewallRead      Permission = "firewall:read"
	PermFirewallRuleWrite Permission = "firewall:rule:write"
	PermFirewallApply     Permission = "firewall:apply"

	PermAlertRead     Permission = "alert:read"
	PermAlertAck      Permission = "alert:acknowledge"
	PermAlertFalsePos Permission = "alert:false_positive"

	PermQuarantineRead    Permission = "quarantine:read"
	PermQuarantineRelease Permission = "quarantine:release"

	PermDNSRead  Permission = "dns:read"
	PermDNSTrust Permission = "dns:trust"
	PermDNSBlock Permission = "dns:block"

	PermWiFiRead   Permission = "wifi:read"
	PermWiFiUpdate Permission = "wifi:update"

	PermSystemRead Permission = "system:read"
	// PermSystemAdmin guards factory reset and reboot. Both are whole-appliance destructive
	// operations added by DECISIONS.md A24; both are additionally restricted to the owner and
	// require re-authentication in the handler, so this bit alone is never sufficient.
	PermSystemAdmin Permission = "system:admin"

	PermUserRead         Permission = "user:read"
	PermUserWrite        Permission = "user:write"
	PermUserDelete       Permission = "user:delete"
	PermSessionReadAll   Permission = "session:read_all"
	PermSessionRevokeAny Permission = "session:revoke_any"
	PermAuditRead        Permission = "audit:read"
)

// readPermissions are the *:read capabilities. Every role holds all of them: viewer is read-only,
// and each higher role is a superset (CLAUDE.md 6.3).
var readPermissions = []Permission{
	PermDeviceRead,
	PermOnboardingRead,
	PermVLANRead,
	PermPolicyRead,
	PermFirewallRead,
	PermAlertRead,
	PermQuarantineRead,
	PermDNSRead,
	PermWiFiRead,
	PermSystemRead,
}

// operatorPermissions are day-to-day operation: no policy changes, no user management.
var operatorPermissions = []Permission{
	PermDeviceUpdate,
	PermDeviceClassify,
	PermInternetWindow,
	PermAlertAck,
	PermQuarantineRelease,
	PermDNSTrust,
	PermDNSBlock,
}

// adminPermissions are full network and security control plus limited user management.
//
// PermUserWrite is included, but the matrix bit is only half the rule: an admin may create and
// modify operator and viewer accounts and never an owner or another admin. That restriction is
// enforced by CanManage as an explicit check, because CLAUDE.md 6.3 requires it not be left as an
// emergent property of the permission set.
var adminPermissions = []Permission{
	PermDeviceDelete,
	PermDevicePSKRotate,
	PermDevicePSKRevoke,
	PermDeviceStaticIP,
	PermOnboardingDecide,
	PermVLANUpdate,
	PermPolicyUpdate,
	PermFirewallRuleWrite,
	PermFirewallApply,
	PermWiFiUpdate,
	PermAlertFalsePos,
	PermUserRead,
	PermSessionReadAll,
	PermAuditRead,
	PermUserWrite,
	PermSessionRevokeAny,
}

// ownerPermissions are the capabilities reserved to the single owner account.
//
// Ownership transfer is deferred this phase (DECISIONS.md A23/D5), so no permission is declared
// for it — a bit with no route behind it invites an invented endpoint.
var ownerPermissions = []Permission{
	PermUserDelete,
	PermSystemAdmin,
}

// rolePermissions is the authoritative role -> permission mapping. Each role is a strict superset
// of the one below it, so it is built by accumulation rather than restated — restating invites the
// two copies drifting apart, and a drift here is a privilege bug.
var rolePermissions = func() map[models.Role]map[Permission]struct{} {
	viewer := readPermissions
	operator := concat(viewer, operatorPermissions)
	admin := concat(operator, adminPermissions)
	owner := concat(admin, ownerPermissions)

	return map[models.Role]map[Permission]struct{}{
		models.RoleViewer:   toSet(viewer),
		models.RoleOperator: toSet(operator),
		models.RoleAdmin:    toSet(admin),
		models.RoleOwner:    toSet(owner),
	}
}()

func concat(sets ...[]Permission) []Permission {
	var out []Permission
	for _, s := range sets {
		out = append(out, s...)
	}
	return out
}

func toSet(perms []Permission) map[Permission]struct{} {
	set := make(map[Permission]struct{}, len(perms))
	for _, p := range perms {
		set[p] = struct{}{}
	}
	return set
}

// HasPermission reports whether role grants perm. An unknown role grants nothing: a corrupted or
// hand-edited role value must fail closed.
func HasPermission(role models.Role, perm Permission) bool {
	perms, ok := rolePermissions[role]
	if !ok {
		return false
	}
	_, ok = perms[perm]
	return ok
}

// PermissionsFor returns role's permissions, sorted, for GET /auth/session and GET /roles.
//
// The result is for rendering the UI only. The server re-checks on every request; a client that
// forges this list gains nothing (CLAUDE.md 6.3).
func PermissionsFor(role models.Role) []Permission {
	perms, ok := rolePermissions[role]
	if !ok {
		return nil
	}
	out := make([]Permission, 0, len(perms))
	for p := range perms {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// AllRoles returns the roles, least to most privileged. Ordering is meaningful: CanManage uses it
// to compare privilege levels.
func AllRoles() []models.Role {
	return []models.Role{models.RoleViewer, models.RoleOperator, models.RoleAdmin, models.RoleOwner}
}

// RoleMatrix returns the full mapping for GET /roles.
func RoleMatrix() map[models.Role][]Permission {
	out := make(map[models.Role][]Permission, len(rolePermissions))
	for _, role := range AllRoles() {
		out[role] = PermissionsFor(role)
	}
	return out
}

// roleRank orders roles by privilege. Used only for comparison, never for granting.
func roleRank(r models.Role) int {
	switch r {
	case models.RoleViewer:
		return 1
	case models.RoleOperator:
		return 2
	case models.RoleAdmin:
		return 3
	case models.RoleOwner:
		return 4
	}
	return 0 // unknown roles rank below everything and can manage nothing
}

// Errors returned by CanManage. Handlers map all of them to 403 permission_denied with a generic
// message: the caller learns that the action was refused, not the internal rule that refused it.
var (
	ErrCannotManageRole    = fmt.Errorf("actor may not manage an account at that role")
	ErrCannotEscalate      = fmt.Errorf("actor may not grant a role at or above its own")
	ErrCannotChangeOwnRole = fmt.Errorf("actor may not change its own role")
	ErrLastOwner           = fmt.Errorf("the last active owner cannot be demoted, disabled or deleted")
	ErrUnknownRole         = fmt.Errorf("unknown role")
)

// CanManage decides whether actor may act on an account whose current role is targetCurrent,
// optionally moving it to targetNew. Pass targetNew == targetCurrent for operations that do not
// change the role (password reset, disable, delete).
//
// This is the explicit check CLAUDE.md 6.3 demands rather than an emergent property of the
// permission matrix. The rules:
//
//   - An owner may manage anyone.
//   - An admin may manage only operator and viewer accounts, and may only grant those roles —
//     never an owner or another admin, in either direction.
//   - Nobody may grant a role at or above their own. This is checked independently of the matrix
//     so that adding a permission bit can never accidentally open an escalation path.
//
// The caller is responsible for two things this function cannot see: that the actor holds the
// relevant permission at all, and the self-role and last-owner guards, which need identity and a
// database count respectively. Use CheckSelfRoleChange and CheckLastOwner for those.
func CanManage(actor, targetCurrent, targetNew models.Role) error {
	if !actor.Valid() || !targetCurrent.Valid() || !targetNew.Valid() {
		return ErrUnknownRole
	}

	if actor == models.RoleOwner {
		return nil
	}

	if actor != models.RoleAdmin {
		// Operator and viewer manage nobody.
		return ErrCannotManageRole
	}

	// An admin may not touch an owner or another admin, whatever the requested change.
	if roleRank(targetCurrent) >= roleRank(models.RoleAdmin) {
		return ErrCannotManageRole
	}
	// ...nor promote anyone to its own level or above.
	if roleRank(targetNew) >= roleRank(actor) {
		return ErrCannotEscalate
	}
	return nil
}

// CheckSelfRoleChange rejects an actor changing its own role, which would otherwise let an admin
// promote itself in a single request.
func CheckSelfRoleChange(actorUserID, targetUserID string, currentRole, newRole models.Role) error {
	if actorUserID == targetUserID && currentRole != newRole {
		return ErrCannotChangeOwnRole
	}
	return nil
}

// CheckLastOwner rejects demoting, disabling or deleting the last active owner.
//
// CLAUDE.md does not require this, but it follows the same reasoning that makes lockouts
// auto-expiring (6.2): an appliance with no reachable administrator is bricked, and there is no
// cloud account to recover from. activeOwnerCount is the number of active owners *including* the
// target.
func CheckLastOwner(targetCurrent models.Role, activeOwnerCount int, stillActiveOwnerAfter bool) error {
	if targetCurrent != models.RoleOwner {
		return nil
	}
	if stillActiveOwnerAfter {
		return nil
	}
	if activeOwnerCount <= 1 {
		return ErrLastOwner
	}
	return nil
}
