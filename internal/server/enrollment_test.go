package server_test

// The device lifecycle, over HTTP, from an appliance that has never seen the device to a device
// sitting in its target segment. This is the flow the product is built around, and until now no
// test walked it end to end because there was no way to create a device at all — the suite could
// only ever reclassify one the seed had invented.

import (
	"net/http"
	"strings"
	"testing"

	"security-hub/internal/models"
)

// TestEnrolAndOnboardADevice walks the whole path: mint a credential, confirm the device is queued
// with no decision made, then place it. The seam that matters is between step one and step three —
// enrolment must produce a row the existing onboarding surface accepts, not a special case.
func TestEnrolAndOnboardADevice(t *testing.T) {
	app, owner := bootstrapped(t)
	admin := signIn(t, app, owner, "installer", models.RoleAdmin)

	res := admin.post(t, "/api/v1/devices/enroll", map[string]any{
		"display_name": "Nursery camera",
		"mac":          "5c:e9:31:ab:cd:ef",
	}).expect(t, http.StatusCreated)

	psk := res.str(t, "psk")
	if psk == "" {
		t.Fatal("enrolment returned no passphrase, so nothing can be configured on the device")
	}
	if ssid := res.str(t, "ssid"); ssid == "" {
		t.Error("enrolment returned no SSID; the installer is not told which network to join")
	}
	qr := res.str(t, "wifi_qr_payload")
	if !strings.HasPrefix(qr, "WIFI:T:WPA;S:") || !strings.Contains(qr, psk) {
		t.Errorf("QR payload is not a scannable Wi-Fi provisioning string: %q", qr)
	}
	if status := res.str(t, "credential_sync.status"); status != "applied" {
		t.Errorf("credential sync = %q, want applied — the response promised a key hostapd has "+
			"not learned", status)
	}

	deviceID := res.str(t, "device.id")
	if vlan := res.num(t, "device.vlan_id"); vlan != float64(models.VLANQuarantine) {
		t.Errorf("enrolled into VLAN %v, want quarantine (%d)", vlan, models.VLANQuarantine)
	}
	if !res.boolAt(t, "device.awaiting_first_connection") {
		t.Error("a device nobody has configured yet does not report as awaiting its first connection")
	}
	if !res.boolAt(t, "device.has_psk") {
		t.Error("the enrolled device does not report holding a credential")
	}

	t.Run("it is queued for an onboarding decision", func(t *testing.T) {
		var queued bool
		for _, d := range owner.get(t, "/api/v1/onboarding/pending").
			expect(t, http.StatusOK).list(t) {
			queued = queued || field(t, d, "id") == deviceID
		}
		if !queued {
			t.Error("the enrolled device is not in the onboarding queue, so no operator will see it")
		}
	})

	t.Run("approval places it in its segment", func(t *testing.T) {
		approve := admin.post(t, "/api/v1/onboarding/"+deviceID+"/approve", map[string]any{
			"vlan_id": models.VLANCam, "display_name": "Nursery camera",
		}).expect(t, http.StatusOK)

		if vlan := approve.num(t, "device.vlan_id"); vlan != float64(models.VLANCam) {
			t.Errorf("after approval the device is in VLAN %v, want %d", vlan, models.VLANCam)
		}
		if approve.str(t, "device.onboarding_state") != "approved" {
			t.Error("the onboarding decision was not recorded, so the device stays in the queue")
		}
	})

	t.Run("the passphrase reaches no audit entry", func(t *testing.T) {
		entries := owner.get(t, "/api/v1/audit?limit=500").expect(t, http.StatusOK).list(t)
		var enrolled bool
		for _, e := range entries {
			object := e.(map[string]any)
			if object["action"] == "device.enroll" {
				enrolled = true
			}
			if details, ok := object["details"].(string); ok && strings.Contains(details, psk) {
				t.Fatal("an audit entry contains the device passphrase")
			}
		}
		if !enrolled {
			t.Error("enrolling a device wrote no audit entry")
		}
	})
}

// TestEnrolmentIsAnAdminCapability. Enrolment hands out a credential for the network. An operator
// runs the appliance day to day and must not be able to add devices to it, and the denial has to be
// audited like every other 403.
func TestEnrolmentIsAnAdminCapability(t *testing.T) {
	app, owner := bootstrapped(t)

	for _, role := range []models.Role{models.RoleOperator, models.RoleViewer} {
		t.Run(string(role)+" is refused", func(t *testing.T) {
			c := signIn(t, app, owner, "u-"+string(role), role)
			c.post(t, "/api/v1/devices/enroll", map[string]any{"display_name": "Sneaky"}).
				expectError(t, http.StatusForbidden, "permission_denied")
		})
	}

	t.Run("the denial is audited with the permission it needed", func(t *testing.T) {
		var found bool
		for _, e := range owner.get(t, "/api/v1/audit?action=authz.denied&limit=500").
			expect(t, http.StatusOK).list(t) {
			details, _ := e.(map[string]any)["details"].(string)
			found = found || strings.Contains(details, "device:enroll")
		}
		if !found {
			t.Error("no authz.denied entry records the device:enroll requirement")
		}
	})
}

// TestEnrolmentRefusesDuplicateHardware. Two device rows sharing one MAC would collide on the
// unique index and split one device's history in two, so the second enrolment has to be refused
// with something the UI can act on rather than a constraint error.
func TestEnrolmentRefusesDuplicateHardware(t *testing.T) {
	app, owner := bootstrapped(t)
	admin := signIn(t, app, owner, "installer", models.RoleAdmin)

	body := map[string]any{"display_name": "Hallway lamp", "mac": "5c:e9:31:00:11:22"}
	admin.post(t, "/api/v1/devices/enroll", body).expect(t, http.StatusCreated)
	admin.post(t, "/api/v1/devices/enroll", body).
		expectError(t, http.StatusConflict, "mac_in_use")
}

// TestRotationReturnsTheSameCredentialShape. A rotation and an enrolment are the same event from
// the installer's side — a passphrase to type in — so they answer with the same object, including
// whether the access point has actually learned the key.
func TestRotationReturnsTheSameCredentialShape(t *testing.T) {
	app, owner := bootstrapped(t)
	admin := signIn(t, app, owner, "installer", models.RoleAdmin)

	deviceID := field(t, owner.get(t, "/api/v1/devices").expect(t, http.StatusOK).list(t)[0], "id")

	res := admin.post(t, "/api/v1/devices/"+deviceID+"/psk/rotate", nil).
		expect(t, http.StatusOK)

	if res.str(t, "psk") == "" {
		t.Error("rotation returned no passphrase")
	}
	if res.str(t, "wifi_qr_payload") == "" {
		t.Error("rotation returned no QR payload, so the installer has to type 43 characters by hand")
	}
	if status := res.str(t, "credential_sync.status"); status != "applied" {
		t.Errorf("credential sync = %q, want applied", status)
	}
}

// TestEnrolmentKeyIsTypable is the acceptance condition at the HTTP boundary. A 43-character
// mixed-case key is unimprovable as a secret and unusable as something to type into a camera,
// and the second property is what decides whether a device ever reaches the network.
func TestEnrolmentKeyIsTypable(t *testing.T) {
	app, owner := bootstrapped(t)
	admin := signIn(t, app, owner, "installer", models.RoleAdmin)

	res := admin.post(t, "/api/v1/devices/enroll", map[string]any{"display_name": "Nursery camera"}).
		expect(t, http.StatusCreated)

	psk := res.str(t, "psk")
	if len(psk) != 12 {
		t.Errorf("issued a %d-character key (%q), want 12", len(psk), psk)
	}
	if psk != strings.ToLower(psk) {
		t.Errorf("issued %q with mixed case", psk)
	}
	if strings.ContainsAny(psk, "01lIoO") {
		t.Errorf("issued %q containing a confusable character", psk)
	}
	if res.boolAt(t, "operator_supplied") {
		t.Error("a generated key is reported as operator-supplied")
	}
}

// An operator may bring their own key — a device whose vendor app will not accept anything else —
// but it still has to be one WPA can carry and one an attacker does not guess first.
func TestEnrolmentAcceptsAndVetsAChosenKey(t *testing.T) {
	app, owner := bootstrapped(t)
	admin := signIn(t, app, owner, "installer", models.RoleAdmin)

	res := admin.post(t, "/api/v1/devices/enroll", map[string]any{
		"display_name": "Hallway camera", "psk": "kitchen-cam-7",
	}).expect(t, http.StatusCreated)

	if got := res.str(t, "psk"); got != "kitchen-cam-7" {
		t.Errorf("psk = %q, want the operator's own key", got)
	}
	if !res.boolAt(t, "operator_supplied") {
		t.Error("an operator-chosen key is not flagged as such")
	}

	admin.post(t, "/api/v1/devices/enroll", map[string]any{
		"display_name": "Weak", "psk": "password123",
	}).expectError(t, http.StatusBadRequest, "weak_device_passphrase")

	// Below WPA's floor the DTO rejects it before the service is reached; either way it is a 400.
	admin.post(t, "/api/v1/devices/enroll", map[string]any{
		"display_name": "Short", "psk": "cam1",
	}).expect(t, http.StatusBadRequest)
}

// The length is configuration, not a constant, so an operator can trade typing effort against
// entropy — bounded by min_psk_entropy, which until now gated nothing at all. Set here through the
// database: PATCH /wifi/settings is unregistered while the radio half of that object is read-only,
// so the settings row is the only way in. The bound itself is pinned in the service tests.
func TestDevicePSKLengthIsConfigurable(t *testing.T) {
	app, owner := bootstrapped(t)
	admin := signIn(t, app, owner, "installer", models.RoleAdmin)

	if err := app.db.Model(&models.WiFiSettings{ID: models.WiFiSettingsID}).
		Update("device_psk_length", 16).Error; err != nil {
		t.Fatalf("set the configured key length: %v", err)
	}

	res := admin.post(t, "/api/v1/devices/enroll", map[string]any{"display_name": "Long key"}).
		expect(t, http.StatusCreated)
	if got := res.str(t, "psk"); len(got) != 16 {
		t.Errorf("key length = %d, want the configured 16", len(got))
	}
}

// TestDeviceListAnswersThreeDifferentQuestions. "Active devices" is ambiguous, and the API has to
// stop being ambiguous about it: enabled is administrative, connected is observed, seen-since is
// historical. A UI that shows one and labels it another is how a sleeping camera gets reported as
// a dead one.
func TestDeviceListAnswersThreeDifferentQuestions(t *testing.T) {
	_, owner := bootstrapped(t)

	all := owner.get(t, "/api/v1/devices?limit=500").expect(t, http.StatusOK)
	if all.num(t, "total") == 0 {
		t.Fatal("no devices to filter")
	}

	t.Run("every device carries both flags", func(t *testing.T) {
		for _, d := range all.list(t) {
			object := d.(map[string]any)
			if _, ok := object["is_active"]; !ok {
				t.Fatal("a device has no is_active")
			}
			if _, ok := object["is_connected"]; !ok {
				t.Fatal("a device has no is_connected; the list cannot answer who is on the network")
			}
		}
	})

	t.Run("enabled and disabled partition the list", func(t *testing.T) {
		enabled := owner.get(t, "/api/v1/devices?active=true&limit=500").expect(t, http.StatusOK)
		disabled := owner.get(t, "/api/v1/devices?active=false&limit=500").expect(t, http.StatusOK)
		if enabled.num(t, "total")+disabled.num(t, "total") != all.num(t, "total") {
			t.Errorf("active=true (%v) + active=false (%v) != all (%v)",
				enabled.num(t, "total"), disabled.num(t, "total"), all.num(t, "total"))
		}
	})

	t.Run("connected and disconnected partition the list", func(t *testing.T) {
		on := owner.get(t, "/api/v1/devices?connected=true&limit=500").expect(t, http.StatusOK)
		off := owner.get(t, "/api/v1/devices?connected=false&limit=500").expect(t, http.StatusOK)
		if on.num(t, "total")+off.num(t, "total") != all.num(t, "total") {
			t.Errorf("connected=true (%v) + connected=false (%v) != all (%v)",
				on.num(t, "total"), off.num(t, "total"), all.num(t, "total"))
		}
		for _, d := range on.list(t) {
			if object := d.(map[string]any); object["is_connected"] != true {
				t.Errorf("connected=true returned a device with is_connected false: %v", object["id"])
			}
		}
	})

	t.Run("seen_since answers the historical question", func(t *testing.T) {
		recent := owner.get(t, "/api/v1/devices?seen_since=2020-01-01T00:00:00Z&limit=500").
			expect(t, http.StatusOK)
		if recent.num(t, "total") == 0 {
			t.Error("no device has ever been seen, yet the seed describes a lived-in network")
		}
		future := owner.get(t, "/api/v1/devices?seen_since=2099-01-01T00:00:00Z&limit=500").
			expect(t, http.StatusOK)
		if future.num(t, "total") != 0 {
			t.Errorf("%v devices were seen in the future", future.num(t, "total"))
		}
		owner.get(t, "/api/v1/devices?seen_since=yesterday").
			expectError(t, http.StatusBadRequest, "invalid_request")
	})

	t.Run("an enrolled device is enabled but not connected", func(t *testing.T) {
		app2, owner2 := bootstrapped(t)
		admin := signIn(t, app2, owner2, "installer", models.RoleAdmin)

		res := admin.post(t, "/api/v1/devices/enroll", map[string]any{"display_name": "Fresh"}).
			expect(t, http.StatusCreated)
		if !res.boolAt(t, "device.is_active") {
			t.Error("a freshly enrolled device is not enabled")
		}
		if res.boolAt(t, "device.is_connected") {
			t.Error("a device nobody has configured yet reports as connected")
		}
	})
}
