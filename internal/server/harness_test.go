package server_test

// The acceptance suite drives the real server — real routes, real middleware chain, real services,
// real SQLite — over HTTP. Nothing is stubbed except the OS integration layer, which is mocked in
// production too during this phase.
//
// That is deliberate. Every criterion in the spec is a statement about what a client observes,
// and several of them are properties of the *chain* rather than of any one component: the setup
// gate running before authentication, CSRF binding to a session rather than to a cookie, a denied
// permission reaching the audit log. A test that called the service directly would pass while the
// wiring was wrong.
//
// Every request runs under a deadline. The reclassification flow spans four repositories and two
// system calls inside a single transaction on a single connection, so its characteristic failure
// mode is a hang rather than a wrong answer — an undeadlined suite would
// stall instead of failing.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"

	"security-hub/internal/auth"
	"security-hub/internal/config"
	"security-hub/internal/database"
	"security-hub/internal/handlers"
	"security-hub/internal/middleware"
	"security-hub/internal/seed"
	"security-hub/internal/server"
	"security-hub/internal/service"
	"security-hub/internal/system/mock"
)

const (
	requestTimeout = 10 * time.Second

	ownerUsername = "owner"
	ownerPassword = "CorrectHorseBatteryStaple1"
)

// appliance is one running server plus everything needed to talk to it.
type appliance struct {
	t          *testing.T
	http       *httptest.Server
	srv        *server.Server
	db         *gorm.DB
	setupToken string
}

// testConfig differs from the shipped defaults in exactly two ways, both to keep the suite from
// testing the clock instead of the behaviour:
//
// - the login timing floor is dropped to zero. It exists so account existence cannot be timed, which is not what any criterion here asserts, and at 750 ms it would add
// minutes across the suite.
// - the per-IP login rate limits are raised. Every request in the suite comes from one address,
// so the shipped 10/minute would start rejecting legitimate test logins partway through.
// Criterion-level rate-limit behaviour is asserted separately, with the real numbers.
//
// Everything else — Argon2id cost, lockout thresholds, session lifetimes — is left alone.
func testConfig(t *testing.T, dbPath string) *config.Config {
	t.Helper()
	return &config.Config{
		Environment: config.EnvDevelopment,
		Server: config.ServerConfig{
			Host: "127.0.0.1", Port: 0, BodyLimit: "1M",
			ReadTimeoutSeconds: 15, WriteTimeoutSeconds: 30, ShutdownTimeoutSeconds: 5,
		},
		Database: config.DBConfig{Path: dbPath},
		CORS:     config.CORSConfig{AllowedOrigins: []string{"http://localhost:5173"}},
		Auth: config.AuthConfig{
			SessionIdleMinutes: 30, SessionAbsoluteHours: 12,
			LoginTimingFloorMS: 0,
			LockoutThreshold:   10, LockoutMinutes: 15, BackoffAfterFailures: 3,
			PasswordMinLength: 12, PasswordMaxLength: 256,
			RateLimit: config.RateLimitConfig{LoginPerMinute: 10000, LoginPerHour: 10000},
		},
		Audit:   config.AuditConfig{RetentionDays: 365},
		Secrets: config.SecretsConfig{DeviceKey: "acceptance-suite-device-key"},
	}
}

// newAppliance boots a fresh, unclaimed appliance: schema migrated, reference data seeded, no user.
// This is the state criterion 13.3 describes, and every other test starts from it.
func newAppliance(t *testing.T) *appliance {
	t.Helper()
	return newApplianceWith(t, nil)
}

// newApplianceWith lets a test swap system-layer dependencies for spies (e.g. an
// always-failing firewall for the drift test) before the services and the reconciler are
// built around them.
func newApplianceWith(t *testing.T, mutate func(*service.Deps)) *appliance {
	t.Helper()

	cfg := testConfig(t, filepath.Join(t.TempDir(), "acceptance.db"))

	db, err := database.Open(cfg.Database.Path, gormlogger.Discard)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() { _ = database.Close(db) })

	if err := database.Migrate(db); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	secrets := mock.NewSecretProvider(cfg.Secrets.DeviceKey)
	deps := service.Deps{
		DB:      db,
		Audit:   auth.NewAppender(),
		Hostapd: mock.NewHostapdManager(db),
		Firewall: mock.NewFirewallRenderer(db, mock.FirewallOptions{
			WANInterface: "eth0", DNSInterception: true,
			ManagementInterfaces:    []string{"tailscale0"},
			ManagementVLANInterface: "br-vlan10", ManagementPorts: []int{22, 443},
		}),
		DHCP:          mock.NewDHCPManager(db, mock.WithDemoGuests()),
		Windows:       mock.NewInternetWindowManager(),
		OUI:           mock.NewOUIResolver(db),
		Suricata:      mock.NewSuricataReader(),
		Resolver:      mock.NewResolverLogReader(),
		Discovery:     mock.NewDiscoveryListener(),
		Control:       mock.NewSystemController("acceptance"),
		Preflight:     mock.NewPreflightReporter(),
		Vulnerability: mock.NewVulnerabilityCatalog(),
	}

	if mutate != nil {
		mutate(&deps)
	}

	sessions := auth.NewSessionManager(secrets,
		cfg.Auth.SessionIdleMinutes, cfg.Auth.SessionAbsoluteHours)
	totp := auth.NewTOTPManager(secrets)

	// Production timings except the backoff, shrunk so retry paths run inside test deadlines.
	rec := service.NewFirewallReconciler(deps, service.ReconcilerConfig{
		Wait:     2 * time.Second,
		Interval: 100 * time.Millisecond,
		Backoff:  []time.Duration{10 * time.Millisecond},
	})

	classification := service.NewClassificationService(deps, rec)
	authSvc := service.NewAuthService(deps, sessions, totp, cfg.Auth)
	setupSvc := service.NewSetupService(deps, cfg.Auth)

	vulnerability := service.NewVulnerabilityService(deps, service.VulnerabilityConfig{
		Enabled: true, MaxResults: 50,
	})
	cveSweep := service.NewCVEScanner(deps, vulnerability, service.CVEScannerConfig{Batch: 10})

	handlerDeps := handlers.Deps{
		Config:         cfg,
		Auth:           authSvc,
		Setup:          setupSvc,
		User:           service.NewUserService(deps, cfg.Auth),
		Device:         service.NewDeviceService(deps, rec),
		Classification: classification,
		Onboarding:     service.NewOnboardingService(deps, classification),
		Firewall:       service.NewFirewallService(deps, rec),
		Alert:          service.NewAlertService(deps, classification),
		DNS:            service.NewDNSService(deps, rec),
		Network:        service.NewNetworkService(deps, rec),
		Audit:          service.NewAuditService(deps),
		Vulnerability:  vulnerability,
		CVEScanner:     cveSweep,
		System: service.NewSystemService(deps, cfg.Database.Path, "test").
			WithVulnerability(vulnerability, cveSweep),
	}

	ctx := context.Background()
	if err := seed.Run(ctx, db); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if err := seed.MaterializeSeedRules(ctx, db); err != nil {
		t.Fatalf("materialise seed rules: %v", err)
	}

	// Started after the seed, mirroring production; stopped (LIFO cleanup) before the database
	// closes.
	recCtx, recCancel := context.WithCancel(context.Background())
	if err := rec.Start(recCtx); err != nil {
		recCancel()
		t.Fatalf("start reconciler: %v", err)
	}
	t.Cleanup(func() {
		recCancel()
		stopCtx, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		if err := rec.Stop(stopCtx); err != nil {
			t.Errorf("stop reconciler: %v", err)
		}
	})

	// The token would be printed to the console on a real boot. Here it is captured instead — the
	// point of criterion 13.3 is that obtaining it needs physical access, not that it is secret
	// from the test that owns the appliance.
	token, err := setupSvc.EnsureSetupToken(ctx)
	if err != nil {
		t.Fatalf("mint setup token: %v", err)
	}

	srv, err := server.New(cfg, handlerDeps, middleware.NewSet(authSvc, setupSvc),
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("build server: %v", err)
	}

	httpSrv := httptest.NewServer(srv.Echo())
	t.Cleanup(httpSrv.Close)

	return &appliance{t: t, http: httpSrv, srv: srv, db: db, setupToken: token}
}

// bootstrapped boots an appliance and completes setup, returning it with a signed-in owner client.
func bootstrapped(t *testing.T) (*appliance, *client) {
	t.Helper()
	return bootstrappedWith(t, nil)
}

func bootstrappedWith(t *testing.T, mutate func(*service.Deps)) (*appliance, *client) {
	t.Helper()
	app := newApplianceWith(t, mutate)

	owner := app.client()
	owner.post(t, "/api/v1/setup/bootstrap", map[string]any{
		"setup_token": app.setupToken,
		"username":    ownerUsername,
		"password":    ownerPassword,
		"full_name":   "Acceptance Owner",
	}).expect(t, http.StatusCreated)

	owner.login(t, ownerUsername, ownerPassword)
	return app, owner
}

// client is one API consumer, with its own cookie jar and CSRF token — the two together are what
// make a session, so separate clients genuinely model separate browsers.
type client struct {
	base string
	http *http.Client
	csrf string
}

func (a *appliance) client() *client {
	a.t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		a.t.Fatalf("cookie jar: %v", err)
	}
	return &client{
		base: a.http.URL,
		http: &http.Client{
			Jar: jar,
			// Redirects would silently drop the method and body on a 3xx; the API never issues one,
			// so any redirect is a bug worth surfacing rather than following.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// login authenticates and stores the CSRF token the response carries, so the client can issue a
// state-changing request immediately.
func (c *client) login(t *testing.T, username, password string) {
	t.Helper()
	res := c.post(t, "/api/v1/auth/login", map[string]any{
		"username": username, "password": password,
	}).expect(t, http.StatusOK)
	c.csrf = res.str(t, "csrf_token")
}

// loginTOTP is login for an account with a second factor enrolled.
func (c *client) loginTOTP(t *testing.T, username, password, code string) *response {
	t.Helper()
	return c.post(t, "/api/v1/auth/login", map[string]any{
		"username": username, "password": password, "totp_code": code,
	})
}

func (c *client) get(t *testing.T, path string) *response {
	t.Helper()
	return c.do(t, http.MethodGet, path, nil)
}

func (c *client) post(t *testing.T, path string, body any) *response {
	t.Helper()
	return c.do(t, http.MethodPost, path, body)
}

func (c *client) patch(t *testing.T, path string, body any) *response {
	t.Helper()
	return c.do(t, http.MethodPatch, path, body)
}

func (c *client) delete(t *testing.T, path string) *response {
	t.Helper()
	return c.do(t, http.MethodDelete, path, nil)
}

// postNoCSRF sends a state-changing request without the header, which is what criterion 13.5
// requires to be rejected.
func (c *client) postNoCSRF(t *testing.T, path string, body any) *response {
	t.Helper()
	saved := c.csrf
	c.csrf = ""
	defer func() { c.csrf = saved }()
	return c.do(t, http.MethodPost, path, body)
}

func (c *client) do(t *testing.T, method, path string, body any) *response {
	t.Helper()

	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("encode request body: %v", err)
		}
		reader = bytes.NewReader(encoded)
	}

	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, method, c.base+path, reader)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.csrf != "" {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}

	res, err := c.http.Do(req)
	if err != nil {
		// A timeout here is the single-connection deadlock, not a slow machine.
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = res.Body.Close() }()

	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	return &response{method: method, path: path, status: res.StatusCode, header: res.Header, raw: raw}
}

// response is one HTTP reply, with just enough accessors to keep the assertions readable.
type response struct {
	method string
	path   string
	status int
	header http.Header
	raw    []byte
}

func (r *response) expect(t *testing.T, status int) *response {
	t.Helper()
	if r.status != status {
		t.Fatalf("%s %s: got status %d, want %d; body: %s",
			r.method, r.path, r.status, status, string(r.raw))
	}
	return r
}

// expectError asserts both the status and the machine-readable code, since the spec makes the
// code the contract and the message merely displayable.
func (r *response) expectError(t *testing.T, status int, code string) *response {
	t.Helper()
	r.expect(t, status)
	got := r.str(t, "error.code")
	if got != code {
		t.Fatalf("%s %s: got error code %q, want %q; body: %s",
			r.method, r.path, got, code, string(r.raw))
	}
	return r
}

func (r *response) json(t *testing.T) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(r.raw, &out); err != nil {
		t.Fatalf("%s %s: decode body %q: %v", r.method, r.path, string(r.raw), err)
	}
	return out
}

// at walks a dotted path through the decoded body, so assertions can name a nested field directly.
func (r *response) at(t *testing.T, path string) any {
	t.Helper()
	var current any = r.json(t)
	for _, part := range strings.Split(path, ".") {
		object, ok := current.(map[string]any)
		if !ok {
			t.Fatalf("%s %s: %q is not an object on the way to %q; body: %s",
				r.method, r.path, part, path, string(r.raw))
		}
		current, ok = object[part]
		if !ok {
			t.Fatalf("%s %s: no field %q; body: %s", r.method, r.path, path, string(r.raw))
		}
	}
	return current
}

func (r *response) str(t *testing.T, path string) string {
	t.Helper()
	value, ok := r.at(t, path).(string)
	if !ok {
		t.Fatalf("%s %s: field %q is not a string; body: %s", r.method, r.path, path, string(r.raw))
	}
	return value
}

func (r *response) boolAt(t *testing.T, path string) bool {
	t.Helper()
	value, ok := r.at(t, path).(bool)
	if !ok {
		t.Fatalf("%s %s: field %q is not a boolean; body: %s", r.method, r.path, path, string(r.raw))
	}
	return value
}

// num returns a numeric field. JSON numbers decode as float64, which is fine for the small integers
// this API returns.
func (r *response) num(t *testing.T, path string) float64 {
	t.Helper()
	value, ok := r.at(t, path).(float64)
	if !ok {
		t.Fatalf("%s %s: field %q is not a number; body: %s", r.method, r.path, path, string(r.raw))
	}
	return value
}

// list returns the `data` array of a list envelope.
func (r *response) list(t *testing.T) []any {
	t.Helper()
	items, ok := r.at(t, "data").([]any)
	if !ok {
		t.Fatalf("%s %s: data is not an array; body: %s", r.method, r.path, string(r.raw))
	}
	return items
}

// field reads a string from one element of a list response.
func field(t *testing.T, item any, name string) string {
	t.Helper()
	object, ok := item.(map[string]any)
	if !ok {
		t.Fatalf("list item is not an object: %#v", item)
	}
	value, ok := object[name].(string)
	if !ok {
		t.Fatalf("list item has no string field %q: %#v", name, object)
	}
	return value
}
