package middleware

import (
	"errors"
	"net/http"
	"strings"

	"github.com/labstack/echo/v4"

	"security-hub/internal/apierr"
	"security-hub/internal/auth"
	"security-hub/internal/models"
	"security-hub/internal/service"
)

// The chain order is fixed and load-bearing:
//
//	RequestID -> Logger -> Recover -> SecurityHeaders -> CORS -> BodyLimit ->
//	SetupGate -> RateLimit -> Authenticated -> CSRF -> RequirePermission -> handler
//
// SetupGate precedes Authenticated because on a fresh database /auth/login must answer 503
// setup_required, not 401 (CLAUDE.md 13.3). CSRF follows Authenticated because the token is bound
// to the session, which does not exist until authentication has run (DECISIONS.md A30).

// Set bundles the middleware constructors so route files take one dependency instead of six.
type Set struct {
	auth  *service.AuthService
	setup *service.SetupService
}

func NewSet(authSvc *service.AuthService, setupSvc *service.SetupService) *Set {
	return &Set{auth: authSvc, setup: setupSvc}
}

// setupExemptPrefixes are reachable before the appliance has an owner.
//
// CLAUDE.md 6.2 lists only the two /setup routes, but 13.3 also expects /healthz and /swagger/*,
// and 13 is the acceptance criterion — so the superset is implemented (DECISIONS.md A16).
var setupExemptPrefixes = []string{
	"/api/v1/setup",
	"/healthz",
	"/swagger",
}

// SetupGate refuses every route except the exempt ones until an owner exists.
//
// The check is a live count on each request rather than a cached flag: `make reset` deletes the
// database under a running process, and a cached value would leave a fresh appliance serving as
// though it were already claimed.
func (s *Set) SetupGate() echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			if isExempt(c.Request().URL.Path, setupExemptPrefixes) {
				return next(c)
			}

			required, err := s.setup.IsSetupRequired(c.Request().Context())
			if err != nil {
				return apierr.Internal(err)
			}
			if required {
				return apierr.Unavailable(apierr.CodeSetupRequired,
					"The appliance has not been configured. Complete setup first.")
			}
			return next(c)
		}
	}
}

// Authenticated resolves the session cookie into a principal.
//
// Failure is always 401 unauthenticated with no detail. Distinguishing "no cookie" from "expired"
// from "revoked" would tell an attacker which of their stolen tokens were once real.
func (s *Set) Authenticated() echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			cookie, err := c.Cookie(auth.SessionCookieName)
			if err != nil || cookie.Value == "" {
				return apierr.New(http.StatusUnauthorized, apierr.CodeUnauthenticated,
					"Authentication is required.")
			}

			session, user, err := s.auth.Authenticate(c.Request().Context(), cookie.Value)
			if err != nil {
				return apierr.New(http.StatusUnauthorized, apierr.CodeUnauthenticated,
					"Authentication is required.")
			}

			SetSession(c, &session)
			SetPrincipal(c, Principal{
				UserID:             user.ID,
				Username:           user.Username,
				Role:               user.Role,
				SessionID:          session.ID,
				MustChangePassword: user.MustChangePassword,
			})
			return next(c)
		}
	}
}

// CSRF enforces the header on every state-changing request.
//
// Echo's built-in CSRF middleware is not used: it is a cookie double-submit with no session
// binding, so a token minted for one session would validate against another while still passing a
// naive "missing header is rejected" test (DECISIONS.md A30).
func (s *Set) CSRF() echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			switch c.Request().Method {
			case http.MethodGet, http.MethodHead, http.MethodOptions:
				// Safe methods are exempt (CLAUDE.md 6.2).
				return next(c)
			}

			session, ok := SessionFrom(c)
			if !ok || session == nil {
				// CSRF runs after Authenticated, so no session here means the chain is misordered.
				return apierr.New(http.StatusUnauthorized, apierr.CodeUnauthenticated,
					"Authentication is required.")
			}

			presented := c.Request().Header.Get(auth.CSRFHeaderName)
			if err := s.auth.VerifyCSRF(c.Request().Context(), *session, presented); err != nil {
				if errors.Is(err, auth.ErrCSRFMismatch) {
					return apierr.Forbidden(apierr.CodeCSRFTokenInvalid,
						"Missing or invalid CSRF token.")
				}
				return apierr.Internal(err)
			}
			return next(c)
		}
	}
}

// RequirePermission enforces CLAUDE.md 6.3's matrix.
//
// A denial is audited with the required permission recorded, which 13.6 asserts explicitly: the
// 403 alone would tell an operator that something was refused but not what authority was missing.
func (s *Set) RequirePermission(required auth.Permission) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			principal, ok := PrincipalFrom(c)
			if !ok {
				return apierr.New(http.StatusUnauthorized, apierr.CodeUnauthenticated,
					"Authentication is required.")
			}
			if principal.Can(required) {
				return next(c)
			}

			s.auditDenial(c, required)
			return apierr.Forbidden(apierr.CodePermissionDenied,
				"You do not have permission to perform this action.")
		}
	}
}

// auditDenial records an authz.denied entry. It is best-effort: a failure to write the audit row
// must not convert a correct 403 into a 500, but every denial that can be recorded is.
func (s *Set) auditDenial(c echo.Context, required auth.Permission) {
	details, err := auth.DeniedDetails(required, c.Request().Method, c.Path())
	if err != nil {
		return
	}
	s.auth.AuditDenial(c.Request().Context(), ActorFrom(c), details)
}

// RequireRole restricts a route to specific roles.
//
// Used for the whole-appliance operations (factory reset, reboot), where the permission matrix has
// no finer-grained bit and owner-only is the intended bar (DECISIONS.md A24).
func (s *Set) RequireRole(roles ...models.Role) echo.MiddlewareFunc {
	allowed := make(map[models.Role]struct{}, len(roles))
	for _, r := range roles {
		allowed[r] = struct{}{}
	}

	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			principal, ok := PrincipalFrom(c)
			if !ok {
				return apierr.New(http.StatusUnauthorized, apierr.CodeUnauthenticated,
					"Authentication is required.")
			}
			if _, permitted := allowed[principal.Role]; !permitted {
				return apierr.Forbidden(apierr.CodePermissionDenied,
					"You do not have permission to perform this action.")
			}
			return next(c)
		}
	}
}

func isExempt(path string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return true
		}
	}
	return false
}
