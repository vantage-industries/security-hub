package server_test

// Properties of the route table itself, none of which any per-endpoint test would catch, because
// each is about the *absence* of something rather than the behaviour of a route that exists.
//
// The load-bearing one: every route but a short allowlist carries
// Authenticated, and there are no unauthenticated data routes. A new endpoint registered on the
// wrong group satisfies every test written for the endpoints that already exist.
//
// The documentation check matters most in this phase specifically: the PWA is being built against
// the generated OpenAPI document in parallel with the backend, so a route that exists but is not
// documented is a feature the frontend will not know it has, and a documented route that does not
// exist is a client written against nothing. `make docs` is a manual step, so without a check the
// two drift silently and are only noticed by whoever is blocked.

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"testing"

	"github.com/labstack/echo/v4"
	"github.com/swaggo/swag"

	"security-hub/internal/apierr"
)

// basePath must match the @BasePath in cmd/api/main.go.
const basePath = "/api/v1"

// undocumented lists routes deliberately absent from the OpenAPI document, each with the reason.
// Anything else that goes missing is a bug, which is the point of keeping this list short and
// explicit rather than filtering by pattern.
var undocumented = map[string]string{
	// Outside the base path, and swag resolves every route against it — publishing this would
	// advertise /api/v1/healthz, which does not exist. Described in the general API description.
	"GET /healthz": "lives outside the OpenAPI base path",
	// Swagger UI itself, not part of the API surface it documents.
	"GET /swagger/*": "serves the document rather than appearing in it",
}

// TestEveryRouteIsDocumented walks the real router and the generated document and requires them to
// agree in both directions.
func TestEveryRouteIsDocumented(t *testing.T) {
	registered := registeredRoutes(t)
	documented := documentedRoutes(t)

	t.Run("every registered route appears in the document", func(t *testing.T) {
		var missing []string
		for route := range registered {
			if _, ok := undocumented[route]; ok {
				continue
			}
			if !documented[route] {
				missing = append(missing, route)
			}
		}
		sort.Strings(missing)
		if len(missing) > 0 {
			t.Fatalf("these routes exist but are not in the OpenAPI document "+
				"(add swaggo annotations and re-run `make docs`):\n %s",
				strings.Join(missing, "\n "))
		}
	})

	t.Run("every documented route actually exists", func(t *testing.T) {
		var phantom []string
		for route := range documented {
			if !registered[route] {
				phantom = append(phantom, route)
			}
		}
		sort.Strings(phantom)
		if len(phantom) > 0 {
			t.Fatalf("the OpenAPI document describes routes the server does not serve "+
				"(fix the @Router annotation and re-run `make docs`):\n %s",
				strings.Join(phantom, "\n "))
		}
	})

	// A stale document is worse than none: it looks authoritative. If this trips, the count is
	// usually the fastest way to see whether a whole file's annotations went missing.
	t.Run("the document is not empty", func(t *testing.T) {
		if len(documented) < 60 {
			t.Fatalf("only %d operations are documented; the API has %d routes — "+
				"has `make docs` been run?", len(documented), len(registered))
		}
	})
}

// unauthenticated is the allowlist, widened to include the two endpoints a
// user who cannot sign in still has to reach: the recovery flow, and the password policy the login
// and bootstrap screens preview.
//
// Written out here rather than imported from the middleware, so widening the real allowlist takes a
// deliberate edit in two places, one of which is a test.
var unauthenticated = map[string]bool{
	"GET /healthz":                     true,
	"GET /swagger/*":                   true,
	"GET /api/v1/setup/status":         true,
	"POST /api/v1/setup/bootstrap":     true,
	"POST /api/v1/auth/login":          true,
	"POST /api/v1/auth/recovery":       true,
	"GET /api/v1/auth/password-policy": true,
}

// TestEveryDataRouteRequiresASession is the "there are no unauthenticated data routes",
// asserted against the router rather than against a list somebody maintains by hand.
//
// Behavioural on purpose: it calls each registered route with no cookie and requires 401. Checking
// that a route carries the middleware would not catch a route registered on the wrong group, which
// is the mistake this exists to find. Authentication is refused before the handler looks anything
// up, so the placeholder path parameters never matter — and if they do, the non-401 is the finding.
func TestEveryDataRouteRequiresASession(t *testing.T) {
	app, _ := bootstrapped(t)
	anonymous := app.client()

	for route := range registeredRoutes(t) {
		if unauthenticated[route] {
			continue
		}
		method, path, ok := strings.Cut(route, " ")
		if !ok {
			t.Fatalf("malformed route key %q", route)
		}

		t.Run(route, func(t *testing.T) {
			anonymous.do(t, method, fillParams(path), map[string]any{}).
				expectError(t, http.StatusUnauthorized, "unauthenticated")
		})
	}
}

// TestAllowlistedRoutesAreReachableWithoutASession is the other half, and the reason the allowlist
// exists at all: an administrator locked out of a hub with no internet still has to reach the
// recovery flow and read the rules for the password they are about to set. A regression that
// required a session here would make the appliance unrecoverable.
func TestAllowlistedRoutesAreReachableWithoutASession(t *testing.T) {
	app, _ := bootstrapped(t)
	anonymous := app.client()

	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{http.MethodGet, "/healthz", nil},
		{http.MethodGet, "/swagger/index.html", nil},
		{http.MethodGet, "/api/v1/setup/status", nil},
		{http.MethodGet, "/api/v1/auth/password-policy", nil},
		{http.MethodPost, "/api/v1/auth/login", map[string]any{
			"username": "nobody", "password": "not the right password at all"}},
		{http.MethodPost, "/api/v1/auth/recovery", map[string]any{
			"username": "nobody", "recovery_code": "wrong", "new_password": "IrrelevantPassword1"}},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			res := anonymous.do(t, tc.method, tc.path, tc.body)

			// Reaching the handler is the assertion. Being refused on the merits is expected for the
			// two credential endpoints, so the status alone cannot decide this: /auth/login answers
			// 401 for bad credentials too. The error *code* is what separates them — `unauthenticated`
			// is the middleware refusing, `invalid_credentials` is the handler having run.
			if res.status == http.StatusUnauthorized &&
				strings.Contains(string(res.raw), `"`+apierr.CodeUnauthenticated+`"`) {
				t.Fatalf("%s %s is on the allowlist but demanded a session; body: %s",
					tc.method, tc.path, string(res.raw))
			}
			if res.status == http.StatusServiceUnavailable {
				t.Fatalf("%s %s is still gated by setup on a bootstrapped appliance", tc.method, tc.path)
			}
		})
	}
}

// fillParams substitutes a concrete value for every Echo path parameter.
func fillParams(path string) string {
	parts := strings.Split(path, "/")
	for i, part := range parts {
		if strings.HasPrefix(part, ":") {
			parts[i] = "placeholder"
		}
	}
	return strings.Join(parts, "/")
}

// registeredRoutes reads the routes off a real server instance, so the source is the router rather
// than a hand-maintained list.
func registeredRoutes(t *testing.T) map[string]bool {
	t.Helper()

	app := newAppliance(t)
	out := map[string]bool{}
	for _, route := range app.srv.Echo().Routes() {
		if route.Method == http.MethodHead || route.Method == http.MethodOptions {
			continue
		}
		// Echo synthesises a not-found entry for every group it creates, under a pseudo-method
		// rather than a real one. They are router bookkeeping, not endpoints, and the central error
		// handler is what actually answers them.
		if route.Method == echo.RouteNotFound {
			continue
		}
		out[route.Method+" "+route.Path] = true
	}
	return out
}

// documentedRoutes parses the generated document, translating its `{param}` placeholders into
// Echo's `:param` form and prefixing the base path so the two sets are comparable.
func documentedRoutes(t *testing.T) map[string]bool {
	t.Helper()

	raw, err := swag.ReadDoc()
	if err != nil {
		t.Fatalf("read the generated OpenAPI document (run `make docs`): %v", err)
	}

	var doc struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatalf("decode the OpenAPI document: %v", err)
	}

	out := map[string]bool{}
	for path, operations := range doc.Paths {
		for method := range operations {
			out[strings.ToUpper(method)+" "+basePath+echoPath(path)] = true
		}
	}
	return out
}

// echoPath rewrites OpenAPI's {id} into Echo's :id.
func echoPath(path string) string {
	var out strings.Builder
	for {
		open := strings.IndexByte(path, '{')
		if open < 0 {
			out.WriteString(path)
			return out.String()
		}
		close := strings.IndexByte(path[open:], '}')
		if close < 0 {
			out.WriteString(path)
			return out.String()
		}
		out.WriteString(path[:open])
		out.WriteByte(':')
		out.WriteString(path[open+1 : open+close])
		path = path[open+close+1:]
	}
}
