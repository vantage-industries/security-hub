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

type Set struct {
	auth  *service.AuthService
	setup *service.SetupService
}

func NewSet(authSvc *service.AuthService, setupSvc *service.SetupService) *Set {
	return &Set{auth: authSvc, setup: setupSvc}
}

var setupExemptPrefixes = []string{
	"/api/v1/setup",
	"/healthz",
	"/swagger",
}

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

func (s *Set) CSRF() echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			switch c.Request().Method {
			case http.MethodGet, http.MethodHead, http.MethodOptions:
				// Safe methods are exempt.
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

func (s *Set) auditDenial(c echo.Context, required auth.Permission) {
	details, err := auth.DeniedDetails(required, c.Request().Method, c.Path())
	if err != nil {
		return
	}
	s.auth.AuditDenial(c.Request().Context(), ActorFrom(c), details)
}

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
