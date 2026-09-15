package server_test

// Smoke tests for the CRUD surface. These are shallower than the acceptance
// tests on purpose: the domain logic behind them is covered by the service suite, so what is being
// checked here is that each endpoint is reachable, wired to the right service, converts to the
// right DTO, and answers the documented status.
//
// They run against a single bootstrapped appliance per domain rather than one per test. Argon2id at
// the OWASP parameters costs real time on every login, and a fresh appliance per subtest would
// spend the suite's whole budget on password hashing rather than on the endpoints.

import (
	"net/http"
	"strconv"
	"strings"
	"testing"

	"security-hub/internal/models"
)

func TestVLANAndPolicyEndpoints(t *testing.T) {
	_, owner := bootstrapped(t)

	t.Run("list VLANs returns the full segmentation scheme", func(t *testing.T) {
		vlans := owner.get(t, "/api/v1/vlans").expect(t, http.StatusOK).list(t)
		if len(vlans) != 8 {
			t.Fatalf("got %d VLANs, want the 8 from the addressing scheme", len(vlans))
		}

		// The reserved segment must be present but flagged undeployed — omitting it would hide the
		// reason a classify into it fails.
		var management map[string]any
		for _, raw := range vlans {
			vlan := raw.(map[string]any)
			if uint(vlan["vid"].(float64)) == models.VLANManagement {
				management = vlan
			}
		}
		if management == nil {
			t.Fatal("VLAN 99 is missing from the list")
		}
		if management["is_deployed"] != false {
			t.Error("VLAN 99 is reserved and must report is_deployed false")
		}
	})

	t.Run("get one VLAN", func(t *testing.T) {
		res := owner.get(t, "/api/v1/vlans/"+vid(models.VLANIoT)).expect(t, http.StatusOK)
		if got := res.str(t, "name"); got != "iot" {
			t.Errorf("got name %q, want iot", got)
		}
		// The VLAN ID is the third octet of the subnet, which is the invariant the whole scheme
		// rests on.
		if got := res.str(t, "subnet_cidr"); got != "192.168.50.0/24" {
			t.Errorf("got subnet %q, want 192.168.50.0/24", got)
		}
	})

	t.Run("unknown VLAN is a 404", func(t *testing.T) {
		owner.get(t, "/api/v1/vlans/4000").expectError(t, http.StatusNotFound, "vlan_not_found")
	})

	t.Run("a non-numeric VLAN is a 400, not a 404", func(t *testing.T) {
		owner.get(t, "/api/v1/vlans/nonsense").
			expectError(t, http.StatusBadRequest, "invalid_request")
	})

	t.Run("patch a VLAN", func(t *testing.T) {
		res := owner.patch(t, "/api/v1/vlans/"+vid(models.VLANGuest), map[string]any{
			"display_name": "Visitors", "client_isolation": true,
		}).expect(t, http.StatusOK)
		if got := res.str(t, "display_name"); got != "Visitors" {
			t.Errorf("got display_name %q, want Visitors", got)
		}

		// A47: both read paths preload the profile, so a plain Save would write the stale foreign
		// key back and silently undo this. Re-read rather than trusting the response.
		after := owner.get(t, "/api/v1/vlans/"+vid(models.VLANGuest)).expect(t, http.StatusOK)
		if got := after.str(t, "display_name"); got != "Visitors" {
			t.Errorf("the change did not persist: got %q", got)
		}
	})

	t.Run("devices in a VLAN", func(t *testing.T) {
		owner.get(t, "/api/v1/vlans/"+vid(models.VLANCam)+"/devices").expect(t, http.StatusOK)
	})

	t.Run("policy profiles and their rules", func(t *testing.T) {
		profiles := owner.get(t, "/api/v1/policy-profiles").expect(t, http.StatusOK).list(t)
		// Six, not five: the original five cannot cover the cloud-native segment.
		if len(profiles) < 6 {
			t.Fatalf("got %d policy profiles, want at least the 6 built-ins", len(profiles))
		}

		id := strconv.Itoa(int(profiles[0].(map[string]any)["id"].(float64)))
		owner.get(t, "/api/v1/policy-profiles/"+id).expect(t, http.StatusOK)

		rules := owner.get(t, "/api/v1/policy-profiles/"+id+"/rules").
			expect(t, http.StatusOK).list(t)
		if len(rules) == 0 {
			t.Error("a built-in profile with no rules would materialise nothing")
		}
	})

	t.Run("unknown profile is a 404", func(t *testing.T) {
		owner.get(t, "/api/v1/policy-profiles/9999").
			expectError(t, http.StatusNotFound, "policy_profile_not_found")
	})
}

func TestFirewallEndpoints(t *testing.T) {
	_, owner := bootstrapped(t)

	t.Run("list rules", func(t *testing.T) {
		rules := owner.get(t, "/api/v1/firewall/rules").expect(t, http.StatusOK).list(t)
		if len(rules) == 0 {
			t.Fatal("the seed materialises rules across every deployed VLAN; none are listed")
		}
	})

	t.Run("filters reject an unknown enum rather than widening the result", func(t *testing.T) {
		owner.get(t, "/api/v1/firewall/rules?scope=nonsense").
			expectError(t, http.StatusBadRequest, "invalid_scope")
		owner.get(t, "/api/v1/firewall/rules?origin=nonsense").
			expectError(t, http.StatusBadRequest, "invalid_origin")
	})

	var ruleID string
	t.Run("create a rule", func(t *testing.T) {
		res := owner.post(t, "/api/v1/firewall/rules", map[string]any{
			"scope": "vlan", "vlan_id": models.VLANIoT, "priority": 500,
			"direction": "egress", "dst_zone": "internet", "protocol": "tcp",
			"dst_port": 443, "action": "accept", "comment": "smoke test rule",
		}).expect(t, http.StatusCreated)

		// Origin is forced server-side: accepting it would let a request launder a hand-written rule
		// into the preset and hide it from the deviation report.
		if got := res.str(t, "origin"); got != string(models.OriginUser) {
			t.Errorf("got origin %q, want user", got)
		}
		ruleID = strconv.Itoa(int(res.num(t, "id")))
	})

	t.Run("the scope invariant is enforced", func(t *testing.T) {
		// scope=vlan without a VLAN, and scope=device carrying one, are the two halves of the
		// invariant the schema cannot express yet.
		owner.post(t, "/api/v1/firewall/rules", map[string]any{
			"scope": "vlan", "priority": 10, "direction": "egress", "action": "drop",
		}).expectError(t, http.StatusBadRequest, "invalid_firewall_rule")

		owner.post(t, "/api/v1/firewall/rules", map[string]any{
			"scope": "device", "vlan_id": models.VLANIoT, "priority": 10,
			"direction": "egress", "action": "drop",
		}).expectError(t, http.StatusBadRequest, "invalid_firewall_rule")
	})

	t.Run("patch a rule", func(t *testing.T) {
		res := owner.patch(t, "/api/v1/firewall/rules/"+ruleID, map[string]any{
			"action": "drop", "comment": "smoke test rule, amended",
		}).expect(t, http.StatusOK)
		if got := res.str(t, "action"); got != string(models.ActionDrop) {
			t.Errorf("got action %q, want drop", got)
		}
	})

	t.Run("a profile-derived rule cannot be edited in place", func(t *testing.T) {
		profileRules := owner.get(t, "/api/v1/firewall/rules?origin=profile").
			expect(t, http.StatusOK).list(t)
		if len(profileRules) == 0 {
			t.Skip("no profile-derived rules to try")
		}
		id := strconv.Itoa(int(profileRules[0].(map[string]any)["id"].(float64)))

		owner.patch(t, "/api/v1/firewall/rules/"+id, map[string]any{"action": "accept"}).
			expectError(t, http.StatusConflict, "profile_rule_immutable")
		owner.delete(t, "/api/v1/firewall/rules/"+id).
			expectError(t, http.StatusConflict, "profile_rule_immutable")
	})

	t.Run("deviations report all three kinds", func(t *testing.T) {
		res := owner.get(t, "/api/v1/firewall/deviations").expect(t, http.StatusOK)
		for _, key := range []string{"added", "modified", "removed"} {
			if res.at(t, key) == nil {
				t.Errorf("the deviation report has no %q section", key)
			}
		}
		// The rule created above is user-authored with no preset behind it, so it must show as added.
		if got := res.num(t, "total"); got == 0 {
			t.Error("a user-authored rule exists but the report shows no deviation")
		}
	})

	t.Run("apply then roll back", func(t *testing.T) {
		applied := owner.post(t, "/api/v1/firewall/apply", nil).expect(t, http.StatusOK)
		generation := int(applied.num(t, "generation"))
		if generation < 1 {
			t.Fatalf("got generation %d, want a positive number", generation)
		}
		if got := applied.str(t, "sync.status"); got != "applied" {
			t.Fatalf("sync.status = %q, want applied within the wait window", got)
		}

		owner.post(t, "/api/v1/firewall/rollback", map[string]any{
			"generation": generation,
		}).expect(t, http.StatusOK)

		// The rollback pins the kernel to the chosen generation and reports it as deliberate,
		// held drift rather than silently re-applying head.
		status := owner.get(t, "/api/v1/firewall/status").expect(t, http.StatusOK)
		if !status.boolAt(t, "rollback_hold") {
			t.Error("rollback_hold is not reported after a rollback")
		}
		if got := int(status.num(t, "applied_generation")); got != generation {
			t.Errorf("applied_generation = %d after rollback, want %d", got, generation)
		}

		owner.post(t, "/api/v1/firewall/rollback", map[string]any{
			"generation": generation + 9999,
		}).expectError(t, http.StatusNotFound, "firewall_generation_not_found")

		// New intent clears the hold and convergence resumes.
		reapplied := owner.post(t, "/api/v1/firewall/apply", nil).expect(t, http.StatusOK)
		if got := reapplied.str(t, "sync.status"); got != "applied" {
			t.Fatalf("post-rollback sync.status = %q, want applied", got)
		}
		status = owner.get(t, "/api/v1/firewall/status").expect(t, http.StatusOK)
		if status.boolAt(t, "rollback_hold") {
			t.Error("a fresh apply must clear the rollback hold")
		}
		if !status.boolAt(t, "in_sync") {
			t.Error("in_sync is false after a converged apply")
		}
	})

	t.Run("delete a rule", func(t *testing.T) {
		owner.delete(t, "/api/v1/firewall/rules/"+ruleID).expect(t, http.StatusNoContent)
		owner.delete(t, "/api/v1/firewall/rules/"+ruleID).
			expectError(t, http.StatusNotFound, "firewall_rule_not_found")
	})
}

func TestDeviceCredentialAndAccessEndpoints(t *testing.T) {
	_, owner := bootstrapped(t)
	device := firstDeviceID(t, owner)

	t.Run("rotate the PSK, once", func(t *testing.T) {
		res := owner.post(t, "/api/v1/devices/"+device+"/psk/rotate", nil).
			expect(t, http.StatusOK)
		psk := res.str(t, "psk")
		if psk == "" {
			t.Fatal("rotation returned no key")
		}

		// The secret is returned once and never stored, so it must not come back on a read.
		after := owner.get(t, "/api/v1/devices/"+device).expect(t, http.StatusOK)
		if strings.Contains(string(after.raw), psk) {
			t.Fatal("the device representation leaks the PSK")
		}
		if !after.boolAt(t, "has_psk") {
			t.Error("has_psk should report the device now holds a credential")
		}
	})

	t.Run("static IP round trip", func(t *testing.T) {
		current := owner.get(t, "/api/v1/devices/"+device).expect(t, http.StatusOK)
		segment := uint(current.num(t, "vlan_id"))

		owner.do(t, http.MethodPut, "/api/v1/devices/"+device+"/static-ip", map[string]any{
			"ip_address": "192.168." + vid(segment) + ".77",
		}).expect(t, http.StatusOK)

		want := "192.168." + vid(segment) + ".77"
		after := owner.get(t, "/api/v1/devices/"+device).expect(t, http.StatusOK)
		if got := after.str(t, "reserved_ip"); got != want {
			t.Errorf("reserved_ip = %q, want %q", got, want)
		}
		if after.str(t, "ip_address") == want {
			t.Error("the lease was rewritten to the reservation; it must keep the held address")
		}

		owner.delete(t, "/api/v1/devices/"+device+"/static-ip").expect(t, http.StatusNoContent)
	})

	t.Run("an address outside the segment is refused", func(t *testing.T) {
		owner.do(t, http.MethodPut, "/api/v1/devices/"+device+"/static-ip", map[string]any{
			"ip_address": "192.168.1.5",
		}).expectError(t, http.StatusBadRequest, "ip_outside_subnet")
	})

	t.Run("internet window round trip", func(t *testing.T) {
		res := owner.post(t, "/api/v1/devices/"+device+"/internet-window", map[string]any{
			"minutes": 30,
		}).expect(t, http.StatusCreated)

		// The expiry is the whole point: a window without one is a permanent rule.
		if res.at(t, "expires_at") == nil {
			t.Error("the window rule carries no expiry")
		}
		if got := res.str(t, "origin"); got != string(models.OriginUser) {
			t.Errorf("got origin %q, want user", got)
		}

		owner.delete(t, "/api/v1/devices/"+device+"/internet-window").
			expect(t, http.StatusNoContent)
	})

	t.Run("a window longer than a day is refused", func(t *testing.T) {
		owner.post(t, "/api/v1/devices/"+device+"/internet-window", map[string]any{
			"minutes": 1441,
		}).expectError(t, http.StatusBadRequest, "validation_failed")
	})

	t.Run("revoke the PSK", func(t *testing.T) {
		owner.delete(t, "/api/v1/devices/"+device+"/psk").expect(t, http.StatusOK)
		owner.delete(t, "/api/v1/devices/"+device+"/psk").
			expectError(t, http.StatusConflict, "no_active_psk")
	})

	t.Run("device sub-resources are reachable", func(t *testing.T) {
		for _, suffix := range []string{"/sessions", "/leases", "/fingerprints", "/domains", "/alerts"} {
			owner.get(t, "/api/v1/devices/"+device+suffix).expect(t, http.StatusOK)
		}
	})

	t.Run("soft delete", func(t *testing.T) {
		owner.delete(t, "/api/v1/devices/"+device).expect(t, http.StatusNoContent)
		owner.get(t, "/api/v1/devices/"+device).
			expectError(t, http.StatusNotFound, "device_not_found")
	})
}

func TestOnboardingAndQuarantineEndpoints(t *testing.T) {
	_, owner := bootstrapped(t)

	pending := owner.get(t, "/api/v1/onboarding/pending").expect(t, http.StatusOK).list(t)
	if len(pending) < 2 {
		t.Fatalf("got %d devices awaiting onboarding, want the 2 the seed places there", len(pending))
	}

	quarantined := owner.get(t, "/api/v1/quarantine").expect(t, http.StatusOK).list(t)

	// The two lists are defined disjointly on purpose: quarantine is everything in the segment,
	// pending is only what has never been classified.
	if len(quarantined) <= len(pending) {
		t.Errorf("quarantine (%d) should be a strict superset of pending (%d) — "+
			"the seed places an IDS-quarantined device there too",
			len(quarantined), len(pending))
	}

	t.Run("approve", func(t *testing.T) {
		id := field(t, pending[0], "id")
		res := owner.post(t, "/api/v1/onboarding/"+id+"/approve", map[string]any{
			"vlan_id": models.VLANIoT, "display_name": "Approved Sensor",
		}).expect(t, http.StatusOK)

		if got := uint(res.num(t, "device.vlan_id")); got != models.VLANIoT {
			t.Errorf("got VLAN %d, want %d", got, models.VLANIoT)
		}
		if got := res.str(t, "device.display_name"); got != "Approved Sensor" {
			t.Errorf("got display_name %q, want Approved Sensor", got)
		}
		// Approving twice must not silently re-run the transition.
		owner.post(t, "/api/v1/onboarding/"+id+"/approve", map[string]any{
			"vlan_id": models.VLANIoT,
		}).expectError(t, http.StatusConflict, "not_pending_onboarding")
	})

	t.Run("reject", func(t *testing.T) {
		id := field(t, pending[1], "id")
		owner.post(t, "/api/v1/onboarding/"+id+"/reject", nil).expect(t, http.StatusOK)

		// A rejected device must stop reappearing in the queue — the state field exists precisely
		// because nothing else could express this.
		after := owner.get(t, "/api/v1/onboarding/pending").expect(t, http.StatusOK).list(t)
		for _, raw := range after {
			if field(t, raw, "id") == id {
				t.Fatal("a rejected device is still awaiting onboarding")
			}
		}
	})

	t.Run("release from quarantine", func(t *testing.T) {
		remaining := owner.get(t, "/api/v1/quarantine").expect(t, http.StatusOK).list(t)
		if len(remaining) == 0 {
			t.Skip("nothing left in quarantine")
		}
		id := field(t, remaining[0], "id")

		owner.post(t, "/api/v1/quarantine/"+id+"/release", map[string]any{
			"target_vlan_id": models.VLANTrusted,
		}).expect(t, http.StatusOK)

		owner.post(t, "/api/v1/quarantine/"+id+"/release", map[string]any{
			"target_vlan_id": models.VLANTrusted,
		}).expectError(t, http.StatusConflict, "not_in_quarantine")
	})
}

func TestAlertAndDNSEndpoints(t *testing.T) {
	_, owner := bootstrapped(t)

	alerts := owner.get(t, "/api/v1/alerts").expect(t, http.StatusOK).list(t)
	if len(alerts) == 0 {
		t.Fatal("the seed produces no alerts")
	}

	t.Run("the list omits the raw payload and the detail view carries it", func(t *testing.T) {
		var withPayload string
		for _, raw := range alerts {
			alert := raw.(map[string]any)
			if _, present := alert["raw_payload"]; present {
				t.Error("the list view must not carry raw_payload")
			}
			withPayload = strconv.Itoa(int(alert["id"].(float64)))
		}

		detail := owner.get(t, "/api/v1/alerts/"+withPayload).expect(t, http.StatusOK)
		if detail.str(t, "raw_payload") == "" {
			t.Error("the detail view carries no raw_payload")
		}
	})

	t.Run("filters", func(t *testing.T) {
		owner.get(t, "/api/v1/alerts?severity=critical").expect(t, http.StatusOK)
		owner.get(t, "/api/v1/alerts?acknowledged=false").expect(t, http.StatusOK)
		owner.get(t, "/api/v1/alerts?severity=nonsense").
			expectError(t, http.StatusBadRequest, "invalid_severity")
		owner.get(t, "/api/v1/alerts?since=yesterday").
			expectError(t, http.StatusBadRequest, "invalid_request")
	})

	t.Run("acknowledge, once", func(t *testing.T) {
		unacked := owner.get(t, "/api/v1/alerts?acknowledged=false").
			expect(t, http.StatusOK).list(t)
		if len(unacked) == 0 {
			t.Skip("every seeded alert is already acknowledged")
		}
		id := strconv.Itoa(int(unacked[0].(map[string]any)["id"].(float64)))

		owner.post(t, "/api/v1/alerts/"+id+"/acknowledge", nil).expect(t, http.StatusOK)
		// Two operators working the same queue must be able to tell who got there first.
		owner.post(t, "/api/v1/alerts/"+id+"/acknowledge", nil).
			expectError(t, http.StatusConflict, "already_acknowledged")
	})

	t.Run("mark a false positive", func(t *testing.T) {
		id := strconv.Itoa(int(alerts[0].(map[string]any)["id"].(float64)))
		owner.post(t, "/api/v1/alerts/"+id+"/false-positive", nil).expect(t, http.StatusOK)
	})

	t.Run("unknown alert is a 404", func(t *testing.T) {
		owner.get(t, "/api/v1/alerts/999999").
			expectError(t, http.StatusNotFound, "alert_not_found")
	})

	t.Run("DNS domains", func(t *testing.T) {
		domains := owner.get(t, "/api/v1/dns/domains").expect(t, http.StatusOK).list(t)
		if len(domains) == 0 {
			t.Fatal("the seed produces no DNS records")
		}
		owner.get(t, "/api/v1/dns/domains?is_new=true").expect(t, http.StatusOK)

		id := strconv.Itoa(int(domains[0].(map[string]any)["id"].(float64)))
		owner.post(t, "/api/v1/dns/domains/"+id+"/trust", nil).expect(t, http.StatusOK)
		owner.post(t, "/api/v1/dns/domains/"+id+"/block", nil).expect(t, http.StatusOK)
		owner.delete(t, "/api/v1/dns/domains/"+id+"/block").expect(t, http.StatusNoContent)

		owner.post(t, "/api/v1/dns/domains/999999/trust", nil).
			expectError(t, http.StatusNotFound, "dns_domain_not_found")
	})
}

func TestWiFiAndSystemEndpoints(t *testing.T) {
	_, owner := bootstrapped(t)

	t.Run("wifi settings are readable", func(t *testing.T) {
		res := owner.get(t, "/api/v1/wifi/settings").expect(t, http.StatusOK)
		if res.str(t, "ssid") == "" {
			t.Fatal("the singleton settings row was not seeded")
		}
	})

	t.Run("the update endpoint is not exposed", func(t *testing.T) {
		owner.patch(t, "/api/v1/wifi/settings", map[string]any{"ssid": "SecurityHub-Lab"}).
			expectError(t, http.StatusNotFound, "not_found")
	})

	t.Run("wifi settings report what the radio actually runs", func(t *testing.T) {
		res := owner.get(t, "/api/v1/wifi/settings").expect(t, http.StatusOK)
		if !res.boolAt(t, "radio.readable") {
			t.Error("the mock radio must report itself as readable")
		}
		if !res.boolAt(t, "radio.in_sync") {
			t.Error("the mock radio diverged from the record it is derived from")
		}
	})

	t.Run("system status aggregates the mocked layer", func(t *testing.T) {
		res := owner.get(t, "/api/v1/system/status").expect(t, http.StatusOK)
		if res.str(t, "version") == "" {
			t.Error("status reports no version")
		}
		if !res.boolAt(t, "database.ok") {
			t.Error("status reports the database as unhealthy")
		}
		if res.num(t, "counts.devices") == 0 {
			t.Error("status reports no devices")
		}
		if got := res.str(t, "preflight.backend"); got != "mock" {
			t.Errorf("preflight.backend = %q, want mock", got)
		}
		if !res.boolAt(t, "preflight.ready") {
			t.Error("the mock backend must always report the preflight as ready")
		}
		if res.str(t, "host.hostname") == "" {
			t.Error("status reports no host info")
		}
		if !res.boolAt(t, "detection.stats_available") {
			t.Error("status reports no IDS stats, so an empty alert list cannot be interpreted")
		}
		if res.num(t, "detection.rules_loaded") == 0 {
			t.Error("status reports 0 rules loaded against a mock engine that has a ruleset")
		}
	})

	t.Run("healthz reveals nothing", func(t *testing.T) {
		res := owner.get(t, "/healthz").expect(t, http.StatusOK)
		body := res.json(t)
		if len(body) != 1 || body["status"] != "ok" {
			t.Errorf("an unauthenticated probe must report liveness and nothing else; got %v", body)
		}
	})
}

func TestUserSessionAndRoleEndpoints(t *testing.T) {
	app, owner := bootstrapped(t)

	const adminPassword = "AdminPassword123456"
	created := owner.post(t, "/api/v1/users", map[string]any{
		"username": "admin", "full_name": "Demo Admin", "email": "admin@example.invalid",
		"role": string(models.RoleAdmin), "password": adminPassword,
	}).expect(t, http.StatusCreated)
	adminID := created.str(t, "id")

	t.Run("a created account must change its password", func(t *testing.T) {
		if !created.boolAt(t, "must_change_password") {
			t.Error("a password chosen by someone else is a shared secret until it is replaced")
		}
	})

	t.Run("no credential field reaches the wire", func(t *testing.T) {
		body := string(owner.get(t, "/api/v1/users/"+adminID).expect(t, http.StatusOK).raw)
		for _, forbidden := range []string{"password_hash", "totp_secret", "token_hash", adminPassword} {
			if strings.Contains(body, forbidden) {
				t.Errorf("the user representation contains %q", forbidden)
			}
		}
	})

	t.Run("list and patch", func(t *testing.T) {
		users := owner.get(t, "/api/v1/users").expect(t, http.StatusOK).list(t)
		if len(users) != 2 {
			t.Fatalf("got %d users, want the owner and the admin", len(users))
		}
		owner.patch(t, "/api/v1/users/"+adminID, map[string]any{
			"full_name": "Renamed Admin",
		}).expect(t, http.StatusOK)
	})

	t.Run("a duplicate username is a 409", func(t *testing.T) {
		owner.post(t, "/api/v1/users", map[string]any{
			"username": "admin", "role": string(models.RoleViewer), "password": adminPassword,
		}).expectError(t, http.StatusConflict, "username_taken")
	})

	t.Run("an admin may not create another admin", func(t *testing.T) {
		admin := app.client()
		admin.login(t, "admin", adminPassword)

		admin.post(t, "/api/v1/users", map[string]any{
			"username": "peer", "role": string(models.RoleAdmin), "password": adminPassword,
		}).expectError(t, http.StatusForbidden, "permission_denied")

		// Nor an owner, and nor may they escalate themselves.
		admin.post(t, "/api/v1/users", map[string]any{
			"username": "usurper", "role": string(models.RoleOwner), "password": adminPassword,
		}).expectError(t, http.StatusForbidden, "permission_denied")

		admin.patch(t, "/api/v1/users/"+adminID, map[string]any{
			"role": string(models.RoleOwner),
		}).expectError(t, http.StatusForbidden, "permission_denied")

		// But an operator is within their authority.
		admin.post(t, "/api/v1/users", map[string]any{
			"username": "operator", "role": string(models.RoleOperator), "password": adminPassword,
		}).expect(t, http.StatusCreated)
	})

	t.Run("the last owner is protected", func(t *testing.T) {
		ownerID := owner.get(t, "/api/v1/auth/session").expect(t, http.StatusOK).str(t, "user_id")

		// Demoting or disabling the only owner would make the appliance permanently
		// unadministrable — the same denial of service the auto-expiring account lockout exists to
		// avoid. Note the guard fires even though the caller is the owner and holds every
		// permission: it is a state invariant, not an authorization question.
		owner.patch(t, "/api/v1/users/"+ownerID, map[string]any{
			"role": string(models.RoleAdmin),
		}).expectError(t, http.StatusForbidden, "permission_denied")
		owner.post(t, "/api/v1/users/"+ownerID+"/disable", nil).
			expectError(t, http.StatusForbidden, "permission_denied")

		// Deletion is refused too, but by the self-delete guard, which runs first. Only an owner
		// holds user:delete, so the last owner can only ever be deleted by themselves — which means
		// this is the guard that actually closes that path, and the last-owner check behind it is
		// defence in depth for a future second owner.
		owner.delete(t, "/api/v1/users/"+ownerID).
			expectError(t, http.StatusConflict, "self_delete")
	})

	t.Run("password reset by an administrator", func(t *testing.T) {
		const replacement = "ResetByOwner1234567"
		owner.post(t, "/api/v1/users/"+adminID+"/password-reset", map[string]any{
			"new_password": replacement,
		}).expect(t, http.StatusOK)

		fresh := app.client()
		fresh.login(t, "admin", replacement)
	})

	t.Run("sessions", func(t *testing.T) {
		own := owner.get(t, "/api/v1/sessions").expect(t, http.StatusOK).list(t)
		if len(own) == 0 {
			t.Fatal("the calling session is not listed")
		}
		current := 0
		for _, raw := range own {
			if raw.(map[string]any)["is_current"] == true {
				current++
			}
		}
		if current != 1 {
			t.Errorf("got %d sessions flagged current, want exactly 1", current)
		}

		owner.get(t, "/api/v1/users/"+adminID+"/sessions").expect(t, http.StatusOK)
	})

	// Returning 404 rather than 403 is what keeps session identifiers unenumerable
	t.Run("someone else's session is a 404 to a caller who cannot revoke any", func(t *testing.T) {
		operator := app.client()
		operator.login(t, "operator", adminPassword)
		operatorSession := operator.get(t, "/api/v1/sessions").expect(t, http.StatusOK).list(t)
		id := field(t, operatorSession[0], "id")

		second := app.client()
		second.login(t, "operator", adminPassword)

		// The owner holds session:revoke_any, so for them it resolves.
		owner.delete(t, "/api/v1/sessions/"+id).expect(t, http.StatusNoContent)

		// The operator does not, so another user's session is indistinguishable from a missing one.
		ownerSessions := owner.get(t, "/api/v1/sessions").expect(t, http.StatusOK).list(t)
		second.delete(t, "/api/v1/sessions/"+field(t, ownerSessions[0], "id")).
			expectError(t, http.StatusNotFound, "session_not_found")
	})

	t.Run("the role matrix is served for the UI", func(t *testing.T) {
		res := owner.get(t, "/api/v1/roles").expect(t, http.StatusOK)
		roles := res.at(t, "roles").(map[string]any)
		for _, role := range []models.Role{
			models.RoleOwner, models.RoleAdmin, models.RoleOperator, models.RoleViewer,
		} {
			if _, present := roles[string(role)]; !present {
				t.Errorf("the matrix omits the %s role", role)
			}
		}
	})

	// Registered rather than left as an undocumented 404, so the contract is explicit
	t.Run("creating a role is an explicit 501", func(t *testing.T) {
		owner.post(t, "/api/v1/roles", map[string]any{"name": "auditor"}).
			expectError(t, http.StatusNotImplemented, "not_implemented")
	})

	t.Run("delete a user", func(t *testing.T) {
		owner.delete(t, "/api/v1/users/"+adminID).expect(t, http.StatusNoContent)
		owner.get(t, "/api/v1/users/"+adminID).
			expectError(t, http.StatusNotFound, "user_not_found")

		// The username must be reclaimable: the unique index survives a soft delete, so it is
		// rewritten on the way out.
		owner.post(t, "/api/v1/users", map[string]any{
			"username": "admin", "role": string(models.RoleViewer), "password": adminPassword,
		}).expect(t, http.StatusCreated)
	})
}

func TestErrorEnvelopeOnTheEdges(t *testing.T) {
	_, owner := bootstrapped(t)

	// Echo's default handler answers these paths, and without the custom one installed it would
	// emit its own {"message":...} shape — the API would advertise one error contract and serve
	// another exactly where nothing looks.
	t.Run("unknown path", func(t *testing.T) {
		owner.get(t, "/api/v1/no-such-thing").expectError(t, http.StatusNotFound, "not_found")
	})

	t.Run("wrong method", func(t *testing.T) {
		// Echo answers 405 only where it can see the path registered under another method. Inside a
		// group it cannot: registering group middleware makes Echo add a catch-all not-found route
		// per group, and that matches first — so a wrong method on an API path is a 404 rather than
		// a 405. Both go through the envelope, which is what this asserts; the status difference is
		// Echo's, and 404 discloses marginally less than 405 anyway.
		owner.delete(t, "/api/v1/vlans").expectError(t, http.StatusNotFound, "not_found")

		// At the root, outside any group, the 405 path is reachable and mapped.
		owner.delete(t, "/healthz").
			expectError(t, http.StatusMethodNotAllowed, "method_not_allowed")
	})

	t.Run("malformed body", func(t *testing.T) {
		res := owner.do(t, http.MethodPost, "/api/v1/firewall/rules", nil)
		if res.status < 400 {
			t.Fatalf("an empty body was accepted: %d", res.status)
		}
		if res.at(t, "error.code") == nil {
			t.Errorf("the error envelope is missing: %s", string(res.raw))
		}
	})

	t.Run("security headers are on every response", func(t *testing.T) {
		res := owner.get(t, "/api/v1/vlans").expect(t, http.StatusOK)
		for header, want := range map[string]string{
			"X-Content-Type-Options": "nosniff",
			"X-Frame-Options":        "DENY",
			"Referrer-Policy":        "no-referrer",
		} {
			if got := res.header.Get(header); got != want {
				t.Errorf("got %s: %q, want %q", header, got, want)
			}
		}
		// Authenticated responses must not be cached: a shared browser would otherwise serve one
		// user's device list to the next.
		if got := res.header.Get("Cache-Control"); !strings.Contains(got, "no-store") {
			t.Errorf("got Cache-Control %q, want no-store", got)
		}
	})

	t.Run("a request ID is echoed back", func(t *testing.T) {
		res := owner.get(t, "/api/v1/vlans").expect(t, http.StatusOK)
		if res.header.Get("X-Request-Id") == "" {
			t.Error("no request ID was returned; logs cannot be correlated to a request")
		}
	})
}

// vid renders a VLAN ID for a URL.
func vid(v uint) string { return strconv.FormatUint(uint64(v), 10) }
