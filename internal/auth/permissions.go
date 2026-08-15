package auth

import (
	"fmt"
	"sort"

	"security-hub/internal/models"
)

type Permission string

const (
	PermDeviceRead      Permission = "device:read"
	PermDeviceEnroll    Permission = "device:enroll"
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

	PermCVERead    Permission = "cve:read"
	PermCVEScan    Permission = "cve:scan"
	PermCVEAck     Permission = "cve:acknowledge"
	PermCVEDismiss Permission = "cve:dismiss"

	PermDNSRead  Permission = "dns:read"
	PermDNSTrust Permission = "dns:trust"
	PermDNSBlock Permission = "dns:block"

	PermWiFiRead            Permission = "wifi:read"
	PermWiFiUpdate          Permission = "wifi:update"
	PermWiFiGuestSecretRead Permission = "wifi:guest_secret:read"

	PermSystemRead         Permission = "system:read"
	PermSystemReboot       Permission = "system:reboot"
	PermSystemFactoryReset Permission = "system:factory_reset"

	PermUserRead         Permission = "user:read"
	PermUserWrite        Permission = "user:write"
	PermUserDelete       Permission = "user:delete"
	PermSessionReadAll   Permission = "session:read_all"
	PermSessionRevokeAny Permission = "session:revoke_any"
	PermAuditRead        Permission = "audit:read"
)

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
	PermCVERead,
}

var operatorPermissions = []Permission{
	PermDeviceUpdate,
	PermDeviceClassify,
	PermInternetWindow,
	PermAlertAck,
	PermQuarantineRelease,
	PermDNSTrust,
	PermDNSBlock,
	PermWiFiGuestSecretRead,
	PermCVEScan,
	PermCVEAck,
}

var adminPermissions = []Permission{
	PermDeviceDelete,
	PermDeviceEnroll,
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
	PermCVEDismiss,
	PermUserRead,
	PermSessionReadAll,
	PermAuditRead,
	PermUserWrite,
	PermSessionRevokeAny,
	PermUserDelete,
	PermSystemReboot,
}

var ownerPermissions = []Permission{
	PermSystemFactoryReset,
}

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

func HasPermission(role models.Role, perm Permission) bool {
	perms, ok := rolePermissions[role]
	if !ok {
		return false
	}
	_, ok = perms[perm]
	return ok
}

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

func AllRoles() []models.Role {
	return []models.Role{models.RoleViewer, models.RoleOperator, models.RoleAdmin, models.RoleOwner}
}

func RoleMatrix() map[models.Role][]Permission {
	out := make(map[models.Role][]Permission, len(rolePermissions))
	for _, role := range AllRoles() {
		out[role] = PermissionsFor(role)
	}
	return out
}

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
	return 0
}

var (
	ErrCannotManageRole    = fmt.Errorf("actor may not manage an account at that role")
	ErrCannotEscalate      = fmt.Errorf("actor may not grant a role at or above its own")
	ErrCannotChangeOwnRole = fmt.Errorf("actor may not change its own role")
	ErrLastOwner           = fmt.Errorf("the last active owner cannot be demoted, disabled or deleted")
	ErrUnknownRole         = fmt.Errorf("unknown role")
)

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

func CheckSelfRoleChange(actorUserID, targetUserID string, currentRole, newRole models.Role) error {
	if actorUserID == targetUserID && currentRole != newRole {
		return ErrCannotChangeOwnRole
	}
	return nil
}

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
