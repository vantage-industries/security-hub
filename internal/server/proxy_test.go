package server_test

// The appliance runs behind nginx on loopback, so every request the API sees comes from 127.0.0.1
// and the real client address arrives in X-Forwarded-For. Getting the trust boundary wrong is not
// cosmetic: the per-IP login rate limit and every audit entry are keyed on the extracted address,
// so a header believed from the wrong peer forges both — an attacker rotates past the lockout and
// writes any address they like into the tamper-evident log.
//
// These drive the handler directly rather than over the wire, because httptest binds loopback and
// the case that matters is a peer that is *not* the proxy.

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// loginFrom replays a failed login from a chosen peer address with a chosen X-Forwarded-For, and
// returns the address the audit log recorded for it.
func loginFrom(t *testing.T, app *appliance, remoteAddr, forwardedFor string) string {
	t.Helper()

	body, err := json.Marshal(map[string]any{
		"username": "nobody", "password": "wrong password entirely",
	})
	if err != nil {
		t.Fatalf("encode: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = remoteAddr
	if forwardedFor != "" {
		req.Header.Set("X-Forwarded-For", forwardedFor)
	}

	rec := httptest.NewRecorder()
	app.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("login returned %d, want 401 for a wrong password", rec.Code)
	}

	var recorded []string
	if err := app.db.Raw(
		"SELECT ip_address FROM audit_logs WHERE action = ? ORDER BY id DESC LIMIT 1",
		"auth.login",
	).Scan(&recorded).Error; err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if len(recorded) == 0 {
		t.Fatal("the failed login wrote no audit entry")
	}
	return recorded[0]
}

// A LAN client is not a proxy, so its X-Forwarded-For is a claim about itself and must be thrown
// away. Every segment on this appliance is an RFC1918 range, which is exactly why the extractor
// cannot use Echo's default trust options — those trust private networks, handing the decision
// straight back to the attacker.
func TestForwardedForFromALANPeerIsIgnored(t *testing.T) {
	app, _ := bootstrapped(t)

	recorded := loginFrom(t, app, "192.168.10.50:41234", "203.0.113.99")

	if recorded == "203.0.113.99" {
		t.Fatal("a LAN client named its own address and the audit log believed it; " +
			"the login rate limit is escapable by rotating one header")
	}
	if recorded != "192.168.10.50" {
		t.Errorf("recorded %q, want the peer address 192.168.10.50", recorded)
	}
}

// Same for the out-of-band management path: Tailscale's CGNAT range is not a proxy either.
func TestForwardedForFromTheTailscalePeerIsIgnored(t *testing.T) {
	app, _ := bootstrapped(t)

	if recorded := loginFrom(t, app, "100.76.232.5:52000", "203.0.113.99"); recorded != "100.76.232.5" {
		t.Errorf("recorded %q, want the peer address 100.76.232.5", recorded)
	}
}

// The other half: nginx on loopback is the one peer whose header is the truth, and without
// honouring it every audit entry on the deployed appliance reads 127.0.0.1.
func TestForwardedForFromTheLoopbackProxyIsHonoured(t *testing.T) {
	app, _ := bootstrapped(t)

	if recorded := loginFrom(t, app, "127.0.0.1:9999", "192.168.10.50"); recorded != "192.168.10.50" {
		t.Errorf("recorded %q; nginx's forwarded address was discarded, so every audit entry "+
			"on the appliance would name the proxy instead of the operator", recorded)
	}
}

// nginx overwrites X-Forwarded-For rather than appending, but a client can still send a list. The
// rightmost entry is the only one the proxy vouches for; anything to its left is attacker-authored.
func TestOnlyTheProxySuppliedHopIsTrusted(t *testing.T) {
	app, _ := bootstrapped(t)

	recorded := loginFrom(t, app, "127.0.0.1:9999", "203.0.113.99, 192.168.10.50")
	if recorded != "192.168.10.50" {
		t.Errorf("recorded %q, want the rightmost hop 192.168.10.50 — a prepended value was "+
			"taken as the client", recorded)
	}
}
