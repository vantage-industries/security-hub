package server_test

import (
	"net/http"
	"strings"
	"testing"

	"security-hub/internal/models"
)

func TestGuestCredentialIsNotAViewerCapability(t *testing.T) {
	app, owner := bootstrapped(t)

	signIn(t, app, owner, "watcher", models.RoleViewer).
		get(t, "/api/v1/wifi/guest/credential").
		expectError(t, http.StatusForbidden, "permission_denied")

	// An operator hosts the visitors, so the reveal has to reach them.
	operator := signIn(t, app, owner, "host", models.RoleOperator)
	body := operator.get(t, "/api/v1/wifi/guest/credential").expect(t, http.StatusOK).json(t)
	passphrase, _ := body["passphrase"].(string)
	if passphrase == "" {
		t.Fatalf("no passphrase in %v", body)
	}
	if qr, _ := body["wifi_qr_payload"].(string); !strings.Contains(qr, passphrase) {
		t.Errorf("the QR payload does not carry the passphrase: %q", qr)
	}

	t.Run("the reveal is audited without the passphrase", func(t *testing.T) {
		var found bool
		for _, e := range owner.get(t,
			"/api/v1/audit?action=wifi.guest_credential_read&limit=500").
			expect(t, http.StatusOK).list(t) {
			entry, _ := e.(map[string]any)
			details, _ := entry["details"].(string)
			if strings.Contains(details, passphrase) {
				t.Fatal("the passphrase reached the audit details")
			}
			found = true
		}
		if !found {
			t.Error("no wifi.guest_credential_read entry was written")
		}
	})
}

// A viewer may still see who is on the guest network; only the key that lets someone join is
// gated. The clients are not devices and carry no device_id.
func TestGuestClientsAreVisibleAndAreNotDevices(t *testing.T) {
	app, owner := bootstrapped(t)

	res := signIn(t, app, owner, "observer", models.RoleViewer).
		get(t, "/api/v1/wifi/guest/clients").expect(t, http.StatusOK)
	clients := res.list(t)
	if len(clients) == 0 {
		t.Fatal("no guest clients; the guest segment should hold leases nobody enrolled")
	}
	if strings.Contains(string(res.raw), "device_id") {
		t.Error("a guest client carries a device_id")
	}

	for _, c := range clients {
		client, _ := c.(map[string]any)
		if ip, _ := client["ip_address"].(string); !strings.HasPrefix(ip, "192.168.20.") {
			t.Errorf("a client outside the guest subnet was listed: %v", client)
		}
	}

	// The same hardware must not also be a device: no enrolment path can reach VID 20.
	for _, d := range owner.get(t, "/api/v1/devices?limit=500").expect(t, http.StatusOK).list(t) {
		device, _ := d.(map[string]any)
		if vid, _ := device["vlan_id"].(float64); uint(vid) == models.VLANGuest {
			t.Errorf("a device row exists in the guest segment: %v", device)
		}
	}
}

func TestWiFiSettingsReportsTheGuestRadio(t *testing.T) {
	_, owner := bootstrapped(t)

	body := owner.get(t, "/api/v1/wifi/settings").expect(t, http.StatusOK).json(t)
	guest, ok := body["guest_radio"].(map[string]any)
	if !ok {
		t.Fatalf("no guest_radio in %v", body)
	}
	if guest["ssid"] == "" || guest["interface"] == body["ssid"] {
		t.Errorf("guest radio is not reported separately: %v", guest)
	}
	if iface, _ := guest["interface"].(string); iface == "wlan1" {
		t.Error("the guest radio was read off the per-device-PSK interface")
	}
}
