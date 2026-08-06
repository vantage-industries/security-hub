package server_test

// One test per acceptance criterion in the spec, named for the criterion it proves
// Criteria 1, 2, 13 and 14 are build-time or inspection properties enforced by
// the Makefile rather than at runtime, and are noted where they would otherwise appear to be
// missing.

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"security-hub/internal/auth"
	"security-hub/internal/models"
	"security-hub/internal/service"
	"security-hub/internal/system"
)

// --- 13.3 --------------------------------------------------------------------------------------

// TestFreshApplianceGatesEveryRouteButTheAllowlist covers acceptance criterion 13.3.
//
// The ordering matters as much as the status: SetupGate runs before Authenticated, so /auth/login
// on an unclaimed appliance answers 503, not 401. A chain in the other order
// would still pass a naive "is it 4xx or 5xx" check.
func TestFreshApplianceGatesEveryRouteButTheAllowlist(t *testing.T) {
	app := newAppliance(t)
	c := app.client()

	t.Run("exempt routes answer normally", func(t *testing.T) {
		c.get(t, "/healthz").expect(t, http.StatusOK)
		c.get(t, "/swagger/index.html").expect(t, http.StatusOK)

		status := c.get(t, "/api/v1/setup/status").expect(t, http.StatusOK)
		if !status.boolAt(t, "setup_required") {
			t.Fatal("a fresh appliance must report setup_required")
		}
	})

	t.Run("everything else is 503 setup_required", func(t *testing.T) {
		for _, path := range []string{
			"/api/v1/devices",
			"/api/v1/vlans",
			"/api/v1/alerts",
			"/api/v1/users",
			"/api/v1/audit",
			"/api/v1/system/status",
			"/api/v1/auth/session",
		} {
			c.get(t, path).expectError(t, http.StatusServiceUnavailable, "setup_required")
		}
	})

	// The gate precedes authentication, so an unclaimed appliance never reaches the credential
	// check — this is the assertion that pins the middleware order.
	t.Run("login is gated too, and gated before it is authenticated", func(t *testing.T) {
		c.post(t, "/api/v1/auth/login", map[string]any{
			"username": "anyone", "password": "does not matter at all",
		}).expectError(t, http.StatusServiceUnavailable, "setup_required")
	})

	t.Run("bootstrap rejects a wrong token and accepts the real one", func(t *testing.T) {
		c.post(t, "/api/v1/setup/bootstrap", map[string]any{
			"setup_token": "not-the-token", "username": "intruder",
			"password": "PlausibleButWrong123",
		}).expectError(t, http.StatusBadRequest, "invalid_setup_token")

		c.post(t, "/api/v1/setup/bootstrap", map[string]any{
			"setup_token": app.setupToken, "username": ownerUsername,
			"password": ownerPassword, "full_name": "Acceptance Owner",
		}).expect(t, http.StatusCreated)

		// A second bootstrap is a takeover path if it is left open.
		c.post(t, "/api/v1/setup/bootstrap", map[string]any{
			"setup_token": app.setupToken, "username": "second",
			"password": ownerPassword,
		}).expectError(t, http.StatusConflict, "setup_already_completed")
	})

	t.Run("the gate lifts once an owner exists", func(t *testing.T) {
		c.login(t, ownerUsername, ownerPassword)
		c.get(t, "/api/v1/devices").expect(t, http.StatusOK)
	})
}

// --- 13.4 --------------------------------------------------------------------------------------

// TestLoginSetsHttpOnlyCookieAndSessionResolvesPermissions covers acceptance criterion 13.4.
func TestLoginSetsHttpOnlyCookieAndSessionResolvesPermissions(t *testing.T) {
	app := newAppliance(t)
	c := app.client()

	c.post(t, "/api/v1/setup/bootstrap", map[string]any{
		"setup_token": app.setupToken, "username": ownerUsername,
		"password": ownerPassword, "full_name": "Acceptance Owner",
	}).expect(t, http.StatusCreated)

	login := c.post(t, "/api/v1/auth/login", map[string]any{
		"username": ownerUsername, "password": ownerPassword,
	}).expect(t, http.StatusOK)

	t.Run("the cookie is httpOnly and carries no readable token", func(t *testing.T) {
		var found *http.Cookie
		for _, cookie := range readSetCookies(login.header) {
			if cookie.Name == auth.SessionCookieName {
				found = cookie
			}
		}
		if found == nil {
			t.Fatalf("no %s cookie was set", auth.SessionCookieName)
		}
		if !found.HttpOnly {
			t.Error("the session cookie must be httpOnly so scripts cannot read it")
		}
		if found.SameSite != http.SameSiteLaxMode {
			t.Errorf("got SameSite %v, want Lax", found.SameSite)
		}
		if found.Value == "" {
			t.Error("the session cookie carries no token")
		}
	})

	// The token is delivered on login so a client can make its first POST without a second round
	// trip.
	t.Run("login already carries a CSRF token", func(t *testing.T) {
		if login.str(t, "csrf_token") == "" {
			t.Fatal("login returned no csrf_token")
		}
	})

	c.csrf = login.str(t, "csrf_token")
	session := c.get(t, "/api/v1/auth/session").expect(t, http.StatusOK)

	t.Run("the session resolves the full permission list", func(t *testing.T) {
		if got := session.str(t, "username"); got != ownerUsername {
			t.Fatalf("got username %q, want %q", got, ownerUsername)
		}
		if got := session.str(t, "role"); got != string(models.RoleOwner) {
			t.Fatalf("got role %q, want owner", got)
		}

		granted := map[string]bool{}
		for _, p := range session.at(t, "permissions").([]any) {
			granted[p.(string)] = true
		}
		// An owner holds everything, so the resolved list must match the in-code matrix exactly —
		// asserting a couple of samples would not catch a truncated list.
		for _, want := range auth.PermissionsFor(models.RoleOwner) {
			if !granted[string(want)] {
				t.Errorf("owner session is missing permission %q", want)
			}
		}
		if len(granted) != len(auth.PermissionsFor(models.RoleOwner)) {
			t.Errorf("got %d permissions, want %d",
				len(granted), len(auth.PermissionsFor(models.RoleOwner)))
		}
	})

	t.Run("the session's CSRF token matches the one login issued", func(t *testing.T) {
		if session.str(t, "csrf_token") != login.str(t, "csrf_token") {
			t.Fatal("GET /auth/session returned a different CSRF token than login did")
		}
	})
}

// --- 13.5 --------------------------------------------------------------------------------------

// TestStateChangingRequestNeedsMatchingCSRFToken covers acceptance criterion 13.5.
//
// The cross-session case is the one that matters. Echo's built-in CSRF middleware is a cookie-based
// double submit, which would pass the "missing header is rejected" check while binding nothing to
// the session — one user's token would validate another's request.
func TestStateChangingRequestNeedsMatchingCSRFToken(t *testing.T) {
	app, owner := bootstrapped(t)
	device := firstDeviceID(t, owner)

	t.Run("missing token is rejected", func(t *testing.T) {
		owner.postNoCSRF(t, "/api/v1/devices/"+device+"/classify", map[string]any{
			"vlan_id": models.VLANTrusted,
		}).expectError(t, http.StatusForbidden, "csrf_token_invalid")
	})

	t.Run("wrong token is rejected", func(t *testing.T) {
		saved := owner.csrf
		owner.csrf = "obviously-not-the-right-token"
		owner.post(t, "/api/v1/devices/"+device+"/classify", map[string]any{
			"vlan_id": models.VLANTrusted,
		}).expectError(t, http.StatusForbidden, "csrf_token_invalid")
		owner.csrf = saved
	})

	t.Run("another session's token is rejected", func(t *testing.T) {
		other := app.client()
		other.login(t, ownerUsername, ownerPassword)

		borrowed := *owner
		borrowed.csrf = other.csrf
		borrowed.post(t, "/api/v1/devices/"+device+"/classify", map[string]any{
			"vlan_id": models.VLANTrusted,
		}).expectError(t, http.StatusForbidden, "csrf_token_invalid")
	})

	t.Run("reads are exempt", func(t *testing.T) {
		saved := owner.csrf
		owner.csrf = ""
		owner.get(t, "/api/v1/devices").expect(t, http.StatusOK)
		owner.csrf = saved
	})

	t.Run("the matching token is accepted", func(t *testing.T) {
		owner.post(t, "/api/v1/devices/"+device+"/classify", map[string]any{
			"vlan_id": models.VLANTrusted,
		}).expect(t, http.StatusOK)
	})
}

// --- 13.6 --------------------------------------------------------------------------------------

// TestViewerCannotClassifyAndTheDenialIsAudited covers acceptance criterion 13.6.
func TestViewerCannotClassifyAndTheDenialIsAudited(t *testing.T) {
	app, owner := bootstrapped(t)
	device := firstDeviceID(t, owner)

	const viewerPassword = "ViewerPassword12345"
	owner.post(t, "/api/v1/users", map[string]any{
		"username": "viewer", "full_name": "Read Only",
		"role": string(models.RoleViewer), "password": viewerPassword,
	}).expect(t, http.StatusCreated)

	viewer := app.client()
	viewer.login(t, "viewer", viewerPassword)

	t.Run("the viewer is refused", func(t *testing.T) {
		viewer.post(t, "/api/v1/devices/"+device+"/classify", map[string]any{
			"vlan_id": models.VLANTrusted,
		}).expectError(t, http.StatusForbidden, "permission_denied")
	})

	t.Run("a viewer may still read", func(t *testing.T) {
		viewer.get(t, "/api/v1/devices").expect(t, http.StatusOK)
	})

	t.Run("the denial reaches the audit log with the permission recorded", func(t *testing.T) {
		entries := owner.get(t, "/api/v1/audit?action=authz.denied").
			expect(t, http.StatusOK).list(t)
		if len(entries) == 0 {
			t.Fatal("no authz.denied entry was written")
		}

		var denial map[string]any
		for _, entry := range entries {
			object := entry.(map[string]any)
			if object["actor_username"] == "viewer" {
				denial = object
			}
		}
		if denial == nil {
			t.Fatalf("no authz.denied entry for the viewer; got %v", entries)
		}
		if denial["result"] != string(models.AuditDenied) {
			t.Errorf("got result %v, want denied", denial["result"])
		}

		// The required permission is what makes the entry actionable: without it the log records
		// that something was refused but not what was being attempted.
		details, _ := denial["details"].(string)
		if !strings.Contains(details, string(auth.PermDeviceClassify)) {
			t.Errorf("details do not name the required permission %q: %s",
				auth.PermDeviceClassify, details)
		}
	})
}

// --- 13.7 --------------------------------------------------------------------------------------

// TestTOTPEnrolmentAndRecoveryCodes covers acceptance criterion 13.7 end to end: setup, confirm with a live
// code, login now requires a code, and a recovery code authenticates exactly once.
func TestTOTPEnrolmentAndRecoveryCodes(t *testing.T) {
	app, owner := bootstrapped(t)

	setup := owner.post(t, "/api/v1/auth/mfa/setup", nil).expect(t, http.StatusOK)
	secret := setup.str(t, "secret")
	if secret == "" {
		t.Fatal("enrolment returned no secret")
	}
	if uri := setup.str(t, "otpauth_uri"); !strings.HasPrefix(uri, "otpauth://") {
		t.Fatalf("got otpauth_uri %q, want an otpauth:// URI", uri)
	}

	// Every accepted code is recorded by its time step so it cannot be replayed within its validity
	// window, so each successful use below has to come from a different step —
	// which is why the suite cannot simply generate the same code twice.
	codes := newTOTPCodes(secret)

	// Enrolment is two-phase: MFA is not active until a live code is verified, so a client that
	// abandons setup halfway cannot lock the account out.
	t.Run("MFA is not active until it is confirmed", func(t *testing.T) {
		fresh := app.client()
		fresh.login(t, ownerUsername, ownerPassword)
	})

	confirmCode := codes.next(t)
	confirm := owner.post(t, "/api/v1/auth/mfa/confirm", map[string]any{
		"totp_code": confirmCode,
	}).expect(t, http.StatusOK)

	var recoveryCodes []string
	for _, raw := range confirm.at(t, "recovery_codes").([]any) {
		recoveryCodes = append(recoveryCodes, raw.(string))
	}
	if len(recoveryCodes) != 10 {
		t.Fatalf("got %d recovery codes, want 10", len(recoveryCodes))
	}

	t.Run("login now requires the code", func(t *testing.T) {
		c := app.client()
		c.post(t, "/api/v1/auth/login", map[string]any{
			"username": ownerUsername, "password": ownerPassword,
		}).expect(t, http.StatusOK)

		// The password verified, so the second factor is announced rather than refused — but no
		// cookie is issued and no partial-auth state is kept.
		res := c.post(t, "/api/v1/auth/login", map[string]any{
			"username": ownerUsername, "password": ownerPassword,
		}).expect(t, http.StatusOK)
		if !res.boolAt(t, "mfa_required") {
			t.Fatal("login without a code must report mfa_required")
		}
		// No partial-auth cookie and no CSRF token: the client resends all three fields, so there is
		// no half-authenticated state to steal.
		if _, present := res.json(t)["csrf_token"]; present {
			t.Fatal("a login pending its second factor must not issue a CSRF token")
		}
		for _, cookie := range readSetCookies(res.header) {
			if cookie.Name == auth.SessionCookieName && cookie.Value != "" {
				t.Fatal("a login pending its second factor must not set a session cookie")
			}
		}
	})

	t.Run("a wrong code fails as generically as a wrong password", func(t *testing.T) {
		c := app.client()
		c.loginTOTP(t, ownerUsername, ownerPassword, "000000").
			expectError(t, http.StatusUnauthorized, "invalid_credentials")
	})

	// The code that activated MFA is spent. Accepting it again would leave a window in which a code
	// observed over the operator's shoulder still works.
	t.Run("a code cannot be replayed within its window", func(t *testing.T) {
		c := app.client()
		c.loginTOTP(t, ownerUsername, ownerPassword, confirmCode).
			expectError(t, http.StatusUnauthorized, "invalid_credentials")
	})

	t.Run("a live code from an unused step signs in", func(t *testing.T) {
		c := app.client()
		c.loginTOTP(t, ownerUsername, ownerPassword, codes.next(t)).
			expect(t, http.StatusOK)
	})

	t.Run("a recovery code authenticates once and cannot be reused", func(t *testing.T) {
		const replacement = "RecoveredPassword123"

		c := app.client()
		c.post(t, "/api/v1/auth/recovery", map[string]any{
			"username": ownerUsername, "recovery_code": recoveryCodes[0],
			"new_password": replacement,
		}).expect(t, http.StatusOK)

		// Reuse must fail, and must fail with the same generic error as any other bad credential.
		c.post(t, "/api/v1/auth/recovery", map[string]any{
			"username": ownerUsername, "recovery_code": recoveryCodes[0],
			"new_password": "YetAnotherPassword12",
		}).expectError(t, http.StatusUnauthorized, "invalid_credentials")

		// The reset actually took effect — and MFA still applies to the recovered account, so
		// recovery resets the password without quietly dropping the second factor.
		after := app.client()
		stillGated := after.post(t, "/api/v1/auth/login", map[string]any{
			"username": ownerUsername, "password": replacement,
		}).expect(t, http.StatusOK)
		if !stillGated.boolAt(t, "mfa_required") {
			t.Fatal("recovery reset the password but silently dropped the second factor")
		}

		after.loginTOTP(t, ownerUsername, replacement, codes.next(t)).
			expect(t, http.StatusOK)
	})
}

// --- 13.8 --------------------------------------------------------------------------------------

// TestPasswordChangeRevokesEveryOtherSession covers acceptance criterion 13.8.
func TestPasswordChangeRevokesEveryOtherSession(t *testing.T) {
	app, first := bootstrapped(t)

	second := app.client()
	second.login(t, ownerUsername, ownerPassword)
	third := app.client()
	third.login(t, ownerUsername, ownerPassword)

	// All three are live before the change, so a later 401 can only be the revocation.
	for _, c := range []*client{first, second, third} {
		c.get(t, "/api/v1/auth/session").expect(t, http.StatusOK)
	}

	const newPassword = "AnEntirelyNewPassword1"
	changed := first.post(t, "/api/v1/auth/password", map[string]any{
		"current_password": ownerPassword, "new_password": newPassword,
	}).expect(t, http.StatusOK)

	t.Run("the other sessions are 401 on their next request", func(t *testing.T) {
		second.get(t, "/api/v1/auth/session").
			expectError(t, http.StatusUnauthorized, "unauthenticated")
		third.get(t, "/api/v1/auth/session").
			expectError(t, http.StatusUnauthorized, "unauthenticated")
	})

	// The caller's own token is rotated rather than revoked — a privilege change never reuses a
	// token, but signing the user out of the client they just used would be gratuitous.
	t.Run("the calling session survives on a rotated token", func(t *testing.T) {
		first.csrf = changed.str(t, "csrf_token")
		if first.csrf == "" {
			t.Fatal("the password change returned no rotated CSRF token")
		}
		first.get(t, "/api/v1/auth/session").expect(t, http.StatusOK)
	})

	t.Run("the new password is the one that works", func(t *testing.T) {
		c := app.client()
		c.post(t, "/api/v1/auth/login", map[string]any{
			"username": ownerUsername, "password": ownerPassword,
		}).expectError(t, http.StatusUnauthorized, "invalid_credentials")
		c.login(t, ownerUsername, newPassword)
	})
}

// --- 13.9 --------------------------------------------------------------------------------------

// TestAuditChainVerifiesAndDetectsTampering covers acceptance criterion 13.9.
//
// The clean-chain half is not a formality. The hash covers a timestamp and a JSON details blob, so
// it only verifies if the bytes survive a database round trip unchanged — precision, HTML escaping
// and re-marshalling are all live hazards. A chain that verified in memory and
// failed after a reload would be worthless.
func TestAuditChainVerifiesAndDetectsTampering(t *testing.T) {
	app, owner := bootstrapped(t)

	// Generate a spread of entries, including one with characters that JSON escaping would rewrite.
	device := firstDeviceID(t, owner)
	owner.patch(t, "/api/v1/devices/"+device, map[string]any{
		"display_name": "Tom & Jerry's <lamp>", "notes": "quotes \" and > angle brackets",
	}).expect(t, http.StatusOK)
	owner.post(t, "/api/v1/devices/"+device+"/classify", map[string]any{
		"vlan_id": models.VLANIoT,
	}).expect(t, http.StatusOK)

	verify := owner.get(t, "/api/v1/audit/verify").expect(t, http.StatusOK)
	if !verify.boolAt(t, "valid") {
		t.Fatalf("an untampered chain must verify; got %s", string(verify.raw))
	}
	checked := verify.num(t, "checked")
	if checked < 3 {
		t.Fatalf("only %v entries were checked; the fixture is not exercising the chain", checked)
	}

	t.Run("editing a row is detected, at the right ID", func(t *testing.T) {
		// Edit through the database directly: the API has no update path for audit_logs by design,
		// which is exactly why the chain is the defence rather than the permission.
		var target struct {
			ID uint
		}
		if err := app.db.Raw(
			"SELECT id FROM audit_logs ORDER BY id LIMIT 1 OFFSET 1").Scan(&target).Error; err != nil {
			t.Fatalf("select an entry to tamper with: %v", err)
		}
		if target.ID == 0 {
			t.Fatal("no second audit entry to tamper with")
		}

		if err := app.db.Exec(
			"UPDATE audit_logs SET action = ? WHERE id = ?",
			"something.else", target.ID).Error; err != nil {
			t.Fatalf("tamper: %v", err)
		}

		broken := owner.get(t, "/api/v1/audit/verify").expect(t, http.StatusOK)
		if broken.boolAt(t, "valid") {
			t.Fatal("a tampered chain must not verify")
		}
		if got := uint(broken.num(t, "broken_at_id")); got != target.ID {
			t.Fatalf("got broken_at_id %d, want %d", got, target.ID)
		}
	})

	// Verification reports integrity; it does not fail. A 500 would conflate a finding with a fault.
	t.Run("a broken chain is still a 200", func(t *testing.T) {
		owner.get(t, "/api/v1/audit/verify").expect(t, http.StatusOK)
	})
}

// --- 13.10 -------------------------------------------------------------------------------------

// TestClassifyIsObservableThroughSubsequentGets covers acceptance criterion 13.10.
//
// Deliberately asserted through the API rather than the returned body: the point of the criterion
// is that the transaction committed, and A47 is a case where the response said one thing while the
// row said another.
func TestClassifyIsObservableThroughSubsequentGets(t *testing.T) {
	_, owner := bootstrapped(t)

	device := deviceInVLAN(t, owner, models.VLANQuarantine)
	before := owner.get(t, "/api/v1/devices/"+device).expect(t, http.StatusOK)
	beforeVLAN := uint(before.num(t, "vlan_id"))

	result := owner.post(t, "/api/v1/devices/"+device+"/classify", map[string]any{
		"vlan_id": models.VLANIoT,
	}).expect(t, http.StatusOK)

	t.Run("the reconciler converged within the wait window", func(t *testing.T) {
		// Criterion 13.10 under the reconciliation model: the intent is committed
		// synchronously, and the ruleset application is eventually consistent within the
		// handler's wait — which for the mock backend means always converged by response time.
		if got := result.str(t, "firewall_sync.status"); got != "applied" {
			t.Fatalf("firewall_sync.status = %q, want applied", got)
		}
		status := owner.get(t, "/api/v1/firewall/status").expect(t, http.StatusOK)
		if !status.boolAt(t, "in_sync") {
			t.Error("GET /firewall/status reports drift after a converged classify")
		}
	})

	t.Run("the device really moved", func(t *testing.T) {
		after := owner.get(t, "/api/v1/devices/"+device).expect(t, http.StatusOK)
		if got := uint(after.num(t, "vlan_id")); got != models.VLANIoT {
			t.Fatalf("got VLAN %d, want %d", got, models.VLANIoT)
		}
		if got := after.str(t, "classification"); got != string(models.ClassIoT) {
			t.Fatalf("got classification %q, want iot", got)
		}
		if after.at(t, "classified_at") == nil {
			t.Error("classified_at was not stamped")
		}
		if got := uint(result.num(t, "previous_vlan_id")); got != beforeVLAN {
			t.Errorf("got previous_vlan_id %d, want %d", got, beforeVLAN)
		}
	})

	t.Run("the old lease closed and a new one opened in the target segment", func(t *testing.T) {
		leases := owner.get(t, "/api/v1/devices/"+device+"/leases").
			expect(t, http.StatusOK).list(t)

		current := 0
		for _, raw := range leases {
			lease := raw.(map[string]any)
			if lease["is_current"] != true {
				continue
			}
			current++
			if got := uint(lease["vlan_id"].(float64)); got != models.VLANIoT {
				t.Errorf("the current lease is in VLAN %d, want %d", got, models.VLANIoT)
			}
		}
		if current != 1 {
			t.Fatalf("got %d current leases, want exactly 1", current)
		}
	})

	// Materialisation is VLAN-scoped: the target segment's profile-derived rules are replaced
	// wholesale, and each one keeps a reference back to the template it came from — which is what
	// makes the deviation report able to name a changed field rather than only "something differs".
	t.Run("firewall rules were materialised from the target profile", func(t *testing.T) {
		rules := owner.get(t,
			"/api/v1/firewall/rules?scope=vlan&origin=profile&vlan_id="+
				strconv.FormatUint(uint64(models.VLANIoT), 10)).
			expect(t, http.StatusOK).list(t)

		if len(rules) == 0 {
			t.Fatal("the target VLAN has no profile-derived rules after classifying")
		}
		if got := int(result.num(t, "rules_applied")); got != len(rules) {
			t.Errorf("rules_applied is %d but the VLAN carries %d profile rules", got, len(rules))
		}
		for _, raw := range rules {
			rule := raw.(map[string]any)
			if rule["origin_ref"] == nil {
				t.Errorf("a materialised rule has no origin_ref back to its template: %v", rule)
			}
		}
	})

	t.Run("the move is in the audit log with both VLANs", func(t *testing.T) {
		entries := owner.get(t, "/api/v1/audit?action=device.classify").
			expect(t, http.StatusOK).list(t)
		if len(entries) == 0 {
			t.Fatal("no device.classify audit entry")
		}
		last := entries[0].(map[string]any)
		if last["resource_id"] != device {
			t.Errorf("got resource_id %v, want %s", last["resource_id"], device)
		}
		details, _ := last["details"].(string)
		if !strings.Contains(details, "vlan_id") {
			t.Errorf("the audit details do not record the VLAN change: %s", details)
		}
	})

	t.Run("a reserved VLAN is refused rather than surfacing a constraint error", func(t *testing.T) {
		owner.post(t, "/api/v1/devices/"+device+"/classify", map[string]any{
			"vlan_id": models.VLANManagement,
		}).expectError(t, http.StatusConflict, "vlan_not_deployed")
	})
}

// --- 13.11 -------------------------------------------------------------------------------------

// TestFirewallPreviewRendersValidNftables covers acceptance criterion 13.11.
func TestFirewallPreviewRendersValidNftables(t *testing.T) {
	app, owner := bootstrapped(t)

	res := owner.get(t, "/api/v1/firewall/preview").expect(t, http.StatusOK)
	ruleset := string(res.raw)

	// text/plain, not JSON: the output is a configuration artifact an operator may diff or pipe to
	// `nft -c`.
	if ct := res.header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("got Content-Type %q, want text/plain", ct)
	}

	for _, want := range []string{"table inet", "chain ", "type filter hook"} {
		if !strings.Contains(ruleset, want) {
			t.Errorf("the ruleset does not contain %q:\n%s", want, ruleset)
		}
	}

	t.Run("braces balance", func(t *testing.T) {
		if open, closed := strings.Count(ruleset, "{"), strings.Count(ruleset, "}"); open != closed {
			t.Fatalf("unbalanced braces: %d open, %d closed:\n%s", open, closed, ruleset)
		}
	})

	// Nothing sweeps expired rows — the kernel enforces expiry — so the renderer has to apply the
	// active-rule predicate itself or the preview drifts from what is installed.
	t.Run("an expired rule does not reach the ruleset", func(t *testing.T) {
		device := firstDeviceID(t, owner)
		created := owner.post(t, "/api/v1/firewall/rules", map[string]any{
			"scope": "device", "device_id": device, "priority": 100,
			"direction": "egress", "dst_zone": "internet", "action": "accept",
			"comment": "acceptance-expired-marker",
		}).expect(t, http.StatusCreated)

		id := int(created.num(t, "id"))
		past := time.Now().UTC().Add(-time.Hour)
		if err := app.db.Exec(
			"UPDATE firewall_rules SET expires_at = ? WHERE id = ?", past, id).Error; err != nil {
			t.Fatalf("expire the rule: %v", err)
		}

		after := string(owner.get(t, "/api/v1/firewall/preview").expect(t, http.StatusOK).raw)
		if strings.Contains(after, "acceptance-expired-marker") {
			t.Errorf("an expired rule reached the rendered ruleset:\n%s", after)
		}
	})
}

// --- 13.12 -------------------------------------------------------------------------------------

// TestOUILookupDetectsRandomisedAndMatchesLongestPrefix covers acceptance criterion 13.12.
func TestOUILookupDetectsRandomisedAndMatchesLongestPrefix(t *testing.T) {
	app, owner := bootstrapped(t)

	t.Run("a locally administered address is reported as randomised", func(t *testing.T) {
		// The locally administered bit is bit 1 of the first octet. 0x02 sets it.
		for _, mac := range []string{"02:11:22:33:44:55", "aa:bb:cc:dd:ee:ff", "b2:00:00:00:00:01"} {
			res := owner.get(t, "/api/v1/oui/lookup?mac="+mac).expect(t, http.StatusOK)
			if !res.boolAt(t, "randomized") {
				t.Errorf("%s has the locally administered bit set but was not reported randomised", mac)
			}
			// There is no vendor behind a randomised address, so no lookup should be attempted.
			if v := res.str(t, "vendor"); v != "" {
				t.Errorf("%s is randomised but resolved to vendor %q", mac, v)
			}
		}
	})

	t.Run("a universally administered address is not", func(t *testing.T) {
		res := owner.get(t, "/api/v1/oui/lookup?mac=00:11:22:33:44:55").expect(t, http.StatusOK)
		if res.boolAt(t, "randomized") {
			t.Error("00:11:22:33:44:55 does not have the locally administered bit set")
		}
	})

	t.Run("the longest prefix wins", func(t *testing.T) {
		// The seed carries an MA-L block plus a longer MA-M or MA-S assignment inside it, precisely
		// so this ordering is exercised.
		var rows []struct {
			Prefix    string
			PrefixLen int
			Vendor    string
		}
		if err := app.db.Raw(
			`SELECT prefix, prefix_len, vendor FROM oui_vendors WHERE prefix_len > 24`).
			Scan(&rows).Error; err != nil {
			t.Fatalf("read the OUI table: %v", err)
		}
		if len(rows) == 0 {
			t.Skip("the seed carries no prefix longer than 24 bits to disambiguate")
		}

		for _, row := range rows {
			mac := padMAC(row.Prefix)
			res := owner.get(t, "/api/v1/oui/lookup?mac="+mac).expect(t, http.StatusOK)
			if res.boolAt(t, "randomized") {
				continue // a locally administered test prefix would never reach the table
			}
			if got := res.str(t, "vendor"); got != row.Vendor {
				t.Errorf("%s: got vendor %q, want the /%d assignment %q",
					mac, got, row.PrefixLen, row.Vendor)
			}
		}
	})

	t.Run("a malformed address is a 400, not a 500", func(t *testing.T) {
		owner.get(t, "/api/v1/oui/lookup?mac=not-a-mac").
			expectError(t, http.StatusBadRequest, "invalid_mac")
		owner.get(t, "/api/v1/oui/lookup").
			expectError(t, http.StatusBadRequest, "invalid_request")
	})

	t.Run("the address comes back formatted", func(t *testing.T) {
		res := owner.get(t, "/api/v1/oui/lookup?mac=001122334455").expect(t, http.StatusOK)
		if got := res.str(t, "mac"); got != "00:11:22:33:44:55" {
			t.Errorf("got mac %q, want 00:11:22:33:44:55", got)
		}
	})
}

// --- helpers -----------------------------------------------------------------------------------

// totpCodes hands out live TOTP codes that never reuse a time step.
//
// Both constraints are real and pull against each other. The server records every accepted code's
// step and refuses a repeat, so a test that needs to authenticate twice needs two
// steps; and it accepts only one step of drift either side of its own current step, so those steps
// have to stay near the server's now.
//
// The naive version — capture a base once, then use offsets -1, 0 and +1 — is wrong, and wrong
// intermittently, which is worse. If the wall clock crosses a 30-second boundary mid-test the
// server's current step advances while the base does not, and the -1 offset becomes two steps stale
// and is correctly rejected. That failed roughly one run in eight.
//
// So each call re-anchors to the current step and picks the first of {now, now+1, now-1} that has
// not already been handed out. A boundary crossing simply shifts which step is chosen next.
type totpCodes struct {
	secret string
	// used holds absolute step numbers, not offsets, so a crossing cannot alias two of them.
	used map[int64]bool
}

func newTOTPCodes(secret string) *totpCodes {
	return &totpCodes{secret: secret, used: map[int64]bool{}}
}

// next returns a live code from a step this test has not spent yet.
func (c *totpCodes) next(t *testing.T) string {
	t.Helper()

	// Re-anchoring alone still leaves a narrow race. The fallback offset of -1 is already at the
	// edge of the window, so if the boundary happens to fall in the milliseconds between generating
	// the code and the server verifying it, that code is two steps stale and is rejected. Waiting
	// out the last sliver of a step removes the case entirely, and only ever costs that sliver.
	if remaining := totpStep - sinceStepStart(time.Now().UTC()); remaining < stepGuard {
		time.Sleep(remaining)
	}

	now := time.Now().UTC()
	for _, offset := range []int64{0, 1, -1} {
		at := now.Add(time.Duration(offset) * totpStep)
		step := at.Unix() / int64(totpStep.Seconds())
		if c.used[step] {
			continue
		}

		value, err := totp.GenerateCode(c.secret, at)
		if err != nil {
			t.Fatalf("generate a TOTP code: %v", err)
		}
		// Marked on handing out rather than on success, so a code deliberately spent on a rejected
		// request is still never offered again.
		c.used[step] = true
		return value
	}

	t.Fatal("every step in the drift window is spent; a test needing a fourth must wait one out")
	return ""
}

const (
	// totpStep is RFC 6238's period, fixed at 30 seconds
	totpStep = 30 * time.Second
	// stepGuard is how much of a step must remain for a freshly generated code to still be inside
	// the drift window by the time the server checks it. A request in this suite takes single-digit
	// milliseconds; a quarter of a second is generous and bounds the worst-case wait.
	stepGuard = 250 * time.Millisecond
)

// sinceStepStart is how far into the current 30-second step t falls.
func sinceStepStart(t time.Time) time.Duration {
	return time.Duration(t.UnixNano() % int64(totpStep))
}

func firstDeviceID(t *testing.T, c *client) string {
	t.Helper()
	devices := c.get(t, "/api/v1/devices").expect(t, http.StatusOK).list(t)
	if len(devices) == 0 {
		t.Fatal("the seed produced no devices")
	}
	return field(t, devices[0], "id")
}

// deviceInVLAN picks a seeded device sitting in the given segment.
func deviceInVLAN(t *testing.T, c *client, vid uint) string {
	t.Helper()
	devices := c.get(t, "/api/v1/devices?vlan="+strconv.FormatUint(uint64(vid), 10)).
		expect(t, http.StatusOK).list(t)
	if len(devices) == 0 {
		t.Fatalf("the seed produced no device in VLAN %d", vid)
	}
	return field(t, devices[0], "id")
}

// --- Step 5: reconciliation ----------------------------------------------------------------------

// brokenFirewall refuses every Apply, standing in for a kernel that will not take the ruleset.
type brokenFirewall struct{ system.FirewallRenderer }

func (brokenFirewall) Apply(context.Context, int, string) error {
	return errors.New("nft: table would not load")
}

// TestFirewallStatusReportsDrift is the reconciliation model's user-visible promise: when the
// kernel cannot be converged, the device move still commits, the response says the sync failed,
// and GET /firewall/status names the drift — observable, never silent.
func TestFirewallStatusReportsDrift(t *testing.T) {
	_, owner := bootstrappedWith(t, func(deps *service.Deps) {
		deps.Firewall = brokenFirewall{deps.Firewall}
	})

	device := deviceInVLAN(t, owner, models.VLANQuarantine)
	result := owner.post(t, "/api/v1/devices/"+device+"/classify", map[string]any{
		"vlan_id": models.VLANIoT,
	}).expect(t, http.StatusOK)

	if got := result.str(t, "firewall_sync.status"); got != "failed" {
		t.Fatalf("firewall_sync.status = %q, want failed", got)
	}
	if result.str(t, "firewall_sync.error") == "" {
		t.Error("a failed sync must carry its error")
	}

	// The intent committed regardless: the device really moved.
	after := owner.get(t, "/api/v1/devices/"+device).expect(t, http.StatusOK)
	if got := uint(after.num(t, "vlan_id")); got != models.VLANIoT {
		t.Fatalf("device is in VLAN %d, want the committed intent %d", got, models.VLANIoT)
	}

	status := owner.get(t, "/api/v1/firewall/status").expect(t, http.StatusOK)
	if status.boolAt(t, "in_sync") {
		t.Error("in_sync is true while the kernel refuses the ruleset")
	}
	if status.num(t, "desired_generation") <= status.num(t, "applied_generation") {
		t.Error("desired must be ahead of applied while convergence fails")
	}
	if status.str(t, "last_error") == "" {
		t.Error("last_error is empty while convergence fails")
	}
}

// TestFirewallStatusIsReadableByEveryRole: firewall:read sits in the *:read row, so even a
// viewer may watch convergence; an anonymous caller may not.
func TestFirewallStatusIsReadableByEveryRole(t *testing.T) {
	app, owner := bootstrapped(t)

	const viewerPassword = "ViewerPassword12345"
	owner.post(t, "/api/v1/users", map[string]any{
		"username": "viewer", "full_name": "Read Only",
		"role": string(models.RoleViewer), "password": viewerPassword,
	}).expect(t, http.StatusCreated)

	viewer := app.client()
	viewer.login(t, "viewer", viewerPassword)
	viewer.get(t, "/api/v1/firewall/status").expect(t, http.StatusOK)

	app.client().get(t, "/api/v1/firewall/status").
		expectError(t, http.StatusUnauthorized, "unauthenticated")
}

// readSetCookies parses the Set-Cookie headers off a response.
func readSetCookies(header http.Header) []*http.Cookie {
	return (&http.Response{Header: header}).Cookies()
}

// padMAC turns a registry prefix into a full MAC by padding with zeros.
func padMAC(prefix string) string {
	padded := prefix + strings.Repeat("0", 12-len(prefix))
	var out strings.Builder
	for i := 0; i < 12; i += 2 {
		if i > 0 {
			out.WriteByte(':')
		}
		out.WriteString(padded[i : i+2])
	}
	return out.String()
}
