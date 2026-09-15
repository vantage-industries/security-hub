package auth_test

import (
	"errors"
	"testing"

	"security-hub/internal/auth"
	"security-hub/internal/models"
)

// TestRoleMatrixMatchesSpec transcribes the table directly, so the mapping is checked
// against the specification rather than against the implementation that produced it. Building the
// roles by accumulation (viewer < operator < admin < owner) is convenient but would hide a
// misplaced entry; this table would not.
//
// device:delete, system:reboot and system:factory_reset fill holes the original permission table
// leaves.
func TestRoleMatrixMatchesSpec(t *testing.T) {
	const (
		O = true  // granted
		x = false // denied
	)

	// owner admin operator viewer
	matrix := []struct {
		perm                           auth.Permission
		owner, admin, operator, viewer bool
	}{
		// *:read and system:read — every role.
		{auth.PermDeviceRead, O, O, O, O},
		{auth.PermOnboardingRead, O, O, O, O},
		{auth.PermVLANRead, O, O, O, O},
		{auth.PermPolicyRead, O, O, O, O},
		{auth.PermFirewallRead, O, O, O, O},
		{auth.PermAlertRead, O, O, O, O},
		{auth.PermQuarantineRead, O, O, O, O},
		{auth.PermDNSRead, O, O, O, O},
		{auth.PermWiFiRead, O, O, O, O},
		{auth.PermSystemRead, O, O, O, O},

		// Day-to-day operation — operator and above.
		{auth.PermDeviceUpdate, O, O, O, x},
		{auth.PermDeviceClassify, O, O, O, x},
		{auth.PermInternetWindow, O, O, O, x},
		{auth.PermAlertAck, O, O, O, x},
		{auth.PermQuarantineRelease, O, O, O, x},
		{auth.PermDNSTrust, O, O, O, x},
		{auth.PermDNSBlock, O, O, O, x},

		// Network and security control — admin and above.
		// Enrolment mints a credential for the onboarding SSID: the same authority as rotating
		// one, deliberately not an operator's to hand out.
		{auth.PermDeviceEnroll, O, O, x, x},
		{auth.PermDevicePSKRotate, O, O, x, x},
		{auth.PermDevicePSKRevoke, O, O, x, x},
		{auth.PermDeviceStaticIP, O, O, x, x},
		{auth.PermDeviceDelete, O, O, x, x},
		{auth.PermOnboardingDecide, O, O, x, x},
		{auth.PermVLANUpdate, O, O, x, x},
		{auth.PermPolicyUpdate, O, O, x, x},
		{auth.PermFirewallRuleWrite, O, O, x, x},
		{auth.PermFirewallApply, O, O, x, x},
		{auth.PermWiFiUpdate, O, O, x, x},
		{auth.PermAlertFalsePos, O, O, x, x},
		{auth.PermUserRead, O, O, x, x},
		{auth.PermSessionReadAll, O, O, x, x},
		{auth.PermAuditRead, O, O, x, x},

		// Rebooting is an availability action: an admin on call must be able to do it.
		{auth.PermSystemReboot, O, O, x, x},

		// Admin holds these, but CanManage constrains what it may do with them (the ⚠️ row).
		{auth.PermUserWrite, O, O, x, x},
		{auth.PermSessionRevokeAny, O, O, x, x},
		{auth.PermUserDelete, O, O, x, x},

		// Owner only — an unrecoverable wipe of the whole appliance.
		{auth.PermSystemFactoryReset, O, x, x, x},
	}

	for _, row := range matrix {
		checks := []struct {
			role models.Role
			want bool
		}{
			{models.RoleOwner, row.owner},
			{models.RoleAdmin, row.admin},
			{models.RoleOperator, row.operator},
			{models.RoleViewer, row.viewer},
		}
		for _, c := range checks {
			if got := auth.HasPermission(c.role, row.perm); got != c.want {
				t.Errorf("HasPermission(%s, %s) = %v, want %v", c.role, row.perm, got, c.want)
			}
		}
	}
}

// TestUnknownRoleGrantsNothing pins fail-closed behaviour. A role value that has been corrupted,
// hand-edited in the database, or added without updating the map must grant nothing at all.
func TestUnknownRoleGrantsNothing(t *testing.T) {
	for _, perm := range []auth.Permission{auth.PermDeviceRead, auth.PermUserDelete, auth.PermSystemFactoryReset} {
		if auth.HasPermission(models.Role("superuser"), perm) {
			t.Errorf("an unknown role was granted %s", perm)
		}
		if auth.HasPermission(models.Role(""), perm) {
			t.Errorf("the empty role was granted %s", perm)
		}
	}
	if got := auth.PermissionsFor(models.Role("superuser")); got != nil {
		t.Errorf("PermissionsFor(unknown) = %v, want nil", got)
	}
}

// TestViewerIsReadOnly is the precondition: a viewer must hold no capability whose
// name implies mutation. Asserting on the shape of the whole set catches a permission added later
// and accidentally dropped into readPermissions.
func TestViewerIsReadOnly(t *testing.T) {
	for _, perm := range auth.PermissionsFor(models.RoleViewer) {
		if !isReadPermission(perm) {
			t.Errorf("viewer holds %s, which is not a read capability", perm)
		}
	}
}

func isReadPermission(p auth.Permission) bool {
	switch p {
	case auth.PermDeviceRead, auth.PermOnboardingRead, auth.PermVLANRead, auth.PermPolicyRead,
		auth.PermFirewallRead, auth.PermAlertRead, auth.PermQuarantineRead, auth.PermDNSRead,
		auth.PermWiFiRead, auth.PermSystemRead, auth.PermCVERead:
		return true
	}
	return false
}

// TestRolesAreSupersets pins the accumulation invariant: every capability a lower role holds must
// also be held by every higher one. A violation would mean promoting a user could silently remove
// an ability.
func TestRolesAreSupersets(t *testing.T) {
	ordered := auth.AllRoles() // viewer -> owner
	for i := 0; i+1 < len(ordered); i++ {
		lower, higher := ordered[i], ordered[i+1]
		for _, perm := range auth.PermissionsFor(lower) {
			if !auth.HasPermission(higher, perm) {
				t.Errorf("%s holds %s but %s does not", lower, perm, higher)
			}
		}
	}
}

// TestCanManage is the privilege-escalation guard from the ⚠️ note, which requires an
// explicit check rather than an emergent property of the matrix.
func TestCanManage(t *testing.T) {
	tests := []struct {
		name                 string
		actor, current, next models.Role
		wantErr              error
	}{
		// Owner may do anything.
		{"owner creates admin", models.RoleOwner, models.RoleAdmin, models.RoleAdmin, nil},
		{"owner promotes viewer to admin", models.RoleOwner, models.RoleViewer, models.RoleAdmin, nil},
		{"owner manages another owner", models.RoleOwner, models.RoleOwner, models.RoleOwner, nil},

		// Admin may manage operator and viewer.
		{"admin manages viewer", models.RoleAdmin, models.RoleViewer, models.RoleViewer, nil},
		{"admin promotes viewer to operator", models.RoleAdmin, models.RoleViewer, models.RoleOperator, nil},
		{"admin demotes operator to viewer", models.RoleAdmin, models.RoleOperator, models.RoleViewer, nil},

		// Admin may not touch an admin or an owner, in either direction.
		{"admin manages admin", models.RoleAdmin, models.RoleAdmin, models.RoleAdmin, auth.ErrCannotManageRole},
		{"admin manages owner", models.RoleAdmin, models.RoleOwner, models.RoleOwner, auth.ErrCannotManageRole},
		{"admin demotes owner", models.RoleAdmin, models.RoleOwner, models.RoleViewer, auth.ErrCannotManageRole},

		// Admin may not escalate anyone to its own level or above.
		{"admin promotes viewer to admin", models.RoleAdmin, models.RoleViewer, models.RoleAdmin, auth.ErrCannotEscalate},
		{"admin promotes operator to owner", models.RoleAdmin, models.RoleOperator, models.RoleOwner, auth.ErrCannotEscalate},

		// Lower roles manage nobody, including themselves.
		{"operator manages viewer", models.RoleOperator, models.RoleViewer, models.RoleViewer, auth.ErrCannotManageRole},
		{"viewer manages viewer", models.RoleViewer, models.RoleViewer, models.RoleViewer, auth.ErrCannotManageRole},

		// Unknown roles fail closed.
		{"unknown actor", models.Role("root"), models.RoleViewer, models.RoleViewer, auth.ErrUnknownRole},
		{"unknown target role", models.RoleOwner, models.RoleViewer, models.Role("root"), auth.ErrUnknownRole},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := auth.CanManage(tc.actor, tc.current, tc.next)
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("CanManage(%s, %s -> %s) = %v, want %v",
					tc.actor, tc.current, tc.next, err, tc.wantErr)
			}
		})
	}
}

func TestCheckSelfRoleChange(t *testing.T) {
	const self, other = "user-1", "user-2"

	if err := auth.CheckSelfRoleChange(self, self, models.RoleAdmin, models.RoleOwner); !errors.Is(err, auth.ErrCannotChangeOwnRole) {
		t.Errorf("self-promotion: got %v, want ErrCannotChangeOwnRole", err)
	}
	// Editing your own profile without touching the role stays allowed.
	if err := auth.CheckSelfRoleChange(self, self, models.RoleAdmin, models.RoleAdmin); err != nil {
		t.Errorf("self-edit with unchanged role: got %v, want nil", err)
	}
	if err := auth.CheckSelfRoleChange(self, other, models.RoleViewer, models.RoleOperator); err != nil {
		t.Errorf("promoting someone else: got %v, want nil", err)
	}
}

// TestCheckLastOwner pins the guard that keeps the appliance administrable. There is no cloud
// account to recover from, so removing the final owner would brick it.
func TestCheckLastOwner(t *testing.T) {
	tests := []struct {
		name         string
		current      models.Role
		activeOwners int
		stillOwner   bool
		wantErr      error
	}{
		{"demoting the only owner", models.RoleOwner, 1, false, auth.ErrLastOwner},
		{"deleting the only owner", models.RoleOwner, 1, false, auth.ErrLastOwner},
		{"demoting one of two owners", models.RoleOwner, 2, false, nil},
		{"editing the only owner without demoting", models.RoleOwner, 1, true, nil},
		{"deleting a non-owner", models.RoleAdmin, 1, false, nil},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := auth.CheckLastOwner(tc.current, tc.activeOwners, tc.stillOwner)
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("got %v, want %v", err, tc.wantErr)
			}
		})
	}
}

// TestRoleMatrixIsExposable confirms GET /roles has something coherent to serve for every role.
func TestRoleMatrixIsExposable(t *testing.T) {
	matrix := auth.RoleMatrix()
	if len(matrix) != len(auth.AllRoles()) {
		t.Fatalf("RoleMatrix has %d roles, want %d", len(matrix), len(auth.AllRoles()))
	}
	for _, role := range auth.AllRoles() {
		perms, ok := matrix[role]
		if !ok || len(perms) == 0 {
			t.Errorf("RoleMatrix[%s] is missing or empty", role)
		}
		// Sorted, so the response is stable and diffable between releases.
		for i := 1; i < len(perms); i++ {
			if perms[i-1] > perms[i] {
				t.Errorf("RoleMatrix[%s] is not sorted at index %d", role, i)
				break
			}
		}
	}
}
