package server_test

// HTTP-level coverage for the administration surface added after the first API pass: the
// enable/disable pair, the widening of user:delete and system:reboot to admin, and the device IPs
// on the device representation. Each is exercised through the real router, because the thing under
// test in every case is the middleware chain as much as the handler.

import (
	"net/http"
	"testing"

	"security-hub/internal/models"
)

const adminPassword = "AdminPassword12345"

// signIn creates an account at the given role and returns a client already signed in as it.
func signIn(t *testing.T, app *appliance, owner *client, username string, role models.Role) *client {
	t.Helper()
	owner.post(t, "/api/v1/users", map[string]any{
		"username": username, "full_name": username,
		"role": string(role), "password": adminPassword,
	}).expect(t, http.StatusCreated)

	c := app.client()
	c.login(t, username, adminPassword)
	return c
}

func userID(t *testing.T, c *client, username string) string {
	t.Helper()
	users := c.get(t, "/api/v1/users").expect(t, http.StatusOK).list(t)
	for _, u := range users {
		object := u.(map[string]any)
		if object["username"] == username {
			return field(t, u, "id")
		}
	}
	t.Fatalf("no user named %q", username)
	return ""
}

// TestDisableAndEnableRoundTrip. A disable endpoint with no counterpart is a one-way door: the only
// way back would be deleting and recreating the account, which loses its audit identity.
func TestDisableAndEnableRoundTrip(t *testing.T) {
	app, owner := bootstrapped(t)
	operator := signIn(t, app, owner, "operator", models.RoleOperator)
	id := userID(t, owner, "operator")

	// The live session proves the account works before it is disabled.
	operator.get(t, "/api/v1/devices").expect(t, http.StatusOK)

	owner.post(t, "/api/v1/users/"+id+"/disable", nil).expect(t, http.StatusOK)

	t.Run("disabling revokes the live session", func(t *testing.T) {
		operator.get(t, "/api/v1/devices").expect(t, http.StatusUnauthorized)
	})

	t.Run("a disabled account cannot sign in", func(t *testing.T) {
		app.client().post(t, "/api/v1/auth/login", map[string]any{
			"username": "operator", "password": adminPassword,
		}).expect(t, http.StatusUnauthorized)
	})

	owner.post(t, "/api/v1/users/"+id+"/enable", nil).expect(t, http.StatusOK)

	t.Run("an enabled account signs in again", func(t *testing.T) {
		revived := app.client()
		revived.login(t, "operator", adminPassword)
		revived.get(t, "/api/v1/devices").expect(t, http.StatusOK)
	})

	t.Run("the round trip is audited", func(t *testing.T) {
		for _, action := range []string{"user.disable", "user.enable"} {
			entries := owner.get(t, "/api/v1/audit?action="+action).
				expect(t, http.StatusOK).list(t)
			if len(entries) == 0 {
				t.Errorf("no %s entry in the audit log", action)
			}
		}
	})
}

// TestEnableClearsALockout. Status and the brute-force lockout are independent, and enabling has to
// clear both — otherwise an account that was locked out and then disabled comes back still unable
// to sign in, with no endpoint left to fix it.
func TestEnableClearsALockout(t *testing.T) {
	app, owner := bootstrapped(t)
	signIn(t, app, owner, "operator", models.RoleOperator)
	id := userID(t, owner, "operator")

	// Fail past the lockout threshold from §6.2.
	attacker := app.client()
	for i := 0; i < 12; i++ {
		attacker.post(t, "/api/v1/auth/login", map[string]any{
			"username": "operator", "password": "wrong password entirely",
		})
	}
	// The correct password is now refused too — that is what a lockout means.
	app.client().post(t, "/api/v1/auth/login", map[string]any{
		"username": "operator", "password": adminPassword,
	}).expect(t, http.StatusUnauthorized)

	owner.post(t, "/api/v1/users/"+id+"/enable", nil).expect(t, http.StatusOK)

	recovered := app.client()
	recovered.login(t, "operator", adminPassword)
	recovered.get(t, "/api/v1/devices").expect(t, http.StatusOK)
}

// TestAdminUserManagementReach. An admin holds user:delete, but only over accounts below it — the
// permission opens the endpoint, CanManage decides who may be on the other end.
func TestAdminUserManagementReach(t *testing.T) {
	app, owner := bootstrapped(t)
	admin := signIn(t, app, owner, "admin", models.RoleAdmin)
	signIn(t, app, owner, "viewer", models.RoleViewer)
	signIn(t, app, owner, "peer", models.RoleAdmin)

	t.Run("an admin deletes a viewer", func(t *testing.T) {
		admin.delete(t, "/api/v1/users/"+userID(t, owner, "viewer")).
			expect(t, http.StatusNoContent)
	})

	t.Run("an admin cannot delete another admin", func(t *testing.T) {
		admin.delete(t, "/api/v1/users/"+userID(t, owner, "peer")).
			expectError(t, http.StatusForbidden, "permission_denied")
	})

	t.Run("an admin cannot delete the owner", func(t *testing.T) {
		admin.delete(t, "/api/v1/users/"+userID(t, owner, ownerUsername)).
			expectError(t, http.StatusForbidden, "permission_denied")
	})

	t.Run("an operator holds no delete capability at all", func(t *testing.T) {
		operator := signIn(t, app, owner, "operator", models.RoleOperator)
		operator.delete(t, "/api/v1/users/"+userID(t, owner, "peer")).
			expectError(t, http.StatusForbidden, "permission_denied")
	})
}

// TestRebootAndFactoryResetSplit. Rebooting is an availability action an on-call admin needs;
// a factory reset destroys every segment, policy and device identity and stays with the owner.
func TestRebootAndFactoryResetSplit(t *testing.T) {
	app, owner := bootstrapped(t)
	admin := signIn(t, app, owner, "admin", models.RoleAdmin)
	operator := signIn(t, app, owner, "operator", models.RoleOperator)

	reboot := func(c *client) *response {
		return c.post(t, "/api/v1/system/reboot", map[string]any{
			"password": adminPassword, "confirm": "reboot",
		})
	}

	t.Run("an admin may reboot", func(t *testing.T) {
		reboot(admin).expect(t, http.StatusOK)
	})

	t.Run("an operator may not", func(t *testing.T) {
		reboot(operator).expectError(t, http.StatusForbidden, "permission_denied")
	})

	t.Run("an admin may not factory-reset", func(t *testing.T) {
		admin.post(t, "/api/v1/system/factory-reset", map[string]any{
			"password": adminPassword, "confirm": "factory-reset",
		}).expectError(t, http.StatusForbidden, "permission_denied")
	})

	t.Run("the owner may", func(t *testing.T) {
		owner.post(t, "/api/v1/system/factory-reset", map[string]any{
			"password": ownerPassword, "confirm": "factory-reset",
		}).expect(t, http.StatusOK)
	})

	// A 403 on a destructive route is exactly the event an operator wants to see later.
	t.Run("the refusals are audited", func(t *testing.T) {
		entries := owner.get(t, "/api/v1/audit?action=authz.denied").
			expect(t, http.StatusOK).list(t)
		if len(entries) < 2 {
			t.Errorf("got %d authz.denied entries, want the reboot and factory-reset refusals",
				len(entries))
		}
	})
}

// TestDeviceCarriesItsAddress. The frontend renders an address column straight off the list
// response; without this it would need one extra request per row.
func TestDeviceCarriesItsAddress(t *testing.T) {
	_, owner := bootstrapped(t)

	devices := owner.get(t, "/api/v1/devices?vlan="+"40").expect(t, http.StatusOK).list(t)
	if len(devices) == 0 {
		t.Fatal("the seed produced no camera")
	}

	object := devices[0].(map[string]any)
	ip, _ := object["ip_address"].(string)
	if ip == "" {
		t.Fatalf("the list response carries no ip_address: %v", object)
	}

	// The detail view must agree with the list view, and the address must belong to the segment.
	detail := owner.get(t, "/api/v1/devices/"+field(t, devices[0], "id")).expect(t, http.StatusOK)
	if got := detail.str(t, "ip_address"); got != ip {
		t.Errorf("detail ip_address = %q, list said %q", got, ip)
	}
	if want := "192.168.40."; len(ip) < len(want) || ip[:len(want)] != want {
		t.Errorf("ip_address = %q, want an address in the camera segment %s0/24", ip, want)
	}
}

// TestDeviceAddressFollowsReclassification. The address is read from the current lease, so moving a
// device between segments has to move the reported address with it — a stale one would point the
// operator at whatever now holds that IP in the old segment.
func TestDeviceAddressFollowsReclassification(t *testing.T) {
	_, owner := bootstrapped(t)
	device := deviceInVLAN(t, owner, models.VLANQuarantine)

	owner.post(t, "/api/v1/devices/"+device+"/classify", map[string]any{
		"vlan_id": models.VLANIoT,
	}).expect(t, http.StatusOK)

	after := owner.get(t, "/api/v1/devices/"+device).expect(t, http.StatusOK)
	ip := after.str(t, "ip_address")
	if want := "192.168.50."; len(ip) < len(want) || ip[:len(want)] != want {
		t.Errorf("ip_address = %q after a move to the IoT segment, want an address in 192.168.50.0/24", ip)
	}
}

// TestDisplayControlRoundTrip verifies that GET and POST /api/v1/system/display
// control the display power state, enforces authorization, and updates status.
func TestDisplayControlRoundTrip(t *testing.T) {
	app, owner := bootstrapped(t)
	admin := signIn(t, app, owner, "admin", models.RoleAdmin)
	operator := signIn(t, app, owner, "operator", models.RoleOperator)

	t.Run("default state is turned on", func(t *testing.T) {
		res := owner.get(t, "/api/v1/system/display").expect(t, http.StatusOK)
		if turnOn, ok := res.at(t, "turn_on").(bool); !ok || !turnOn {
			t.Errorf("expected turn_on to be true by default, got %v", res.at(t, "turn_on"))
		}
	})

	t.Run("admin can toggle display off", func(t *testing.T) {
		res := admin.post(t, "/api/v1/system/display", map[string]any{
			"turn_on": false,
		}).expect(t, http.StatusOK)
		if turnOn, ok := res.at(t, "turn_on").(bool); !ok || turnOn {
			t.Errorf("expected turn_on to be false after toggle, got %v", res.at(t, "turn_on"))
		}

		getRes := operator.get(t, "/api/v1/system/display").expect(t, http.StatusOK)
		if turnOn, ok := getRes.at(t, "turn_on").(bool); !ok || turnOn {
			t.Errorf("expected turn_on to be false on GET, got %v", getRes.at(t, "turn_on"))
		}
	})

	t.Run("operator cannot toggle display", func(t *testing.T) {
		operator.post(t, "/api/v1/system/display", map[string]any{
			"turn_on": true,
		}).expectError(t, http.StatusForbidden, "permission_denied")
	})

	t.Run("owner can toggle display back on", func(t *testing.T) {
		res := owner.post(t, "/api/v1/system/display", map[string]any{
			"turn_on": true,
		}).expect(t, http.StatusOK)
		if turnOn, ok := res.at(t, "turn_on").(bool); !ok || !turnOn {
			t.Errorf("expected turn_on to be true after re-enabling, got %v", res.at(t, "turn_on"))
		}
	})
}

