package handlers

import (
	"errors"
	"net/http"
	"time"

	"github.com/labstack/echo/v4"

	"security-hub/internal/auth"
	"security-hub/internal/dto"
	"security-hub/internal/middleware"
	"security-hub/internal/service"
)

// AuthHandler serves CLAUDE.md 6.5's identity surface.
type AuthHandler struct {
	deps Deps
}

func NewAuthHandler(deps Deps) *AuthHandler { return &AuthHandler{deps: deps} }

// SetupStatus reports whether the appliance still needs bootstrapping.
func (h *AuthHandler) SetupStatus(c echo.Context) error {
	required, err := h.deps.Setup.IsSetupRequired(c.Request().Context())
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.SetupStatusResponse{SetupRequired: required})
}

// Bootstrap creates the first owner from the one-time setup token.
func (h *AuthHandler) Bootstrap(c echo.Context) error {
	var req dto.BootstrapRequest
	if err := middleware.Bind(c, &req); err != nil {
		return err
	}

	owner, err := h.deps.Setup.Bootstrap(c.Request().Context(), service.BootstrapRequest{
		SetupToken: req.SetupToken, Username: req.Username,
		Password: req.Password, FullName: req.FullName,
		IPAddress: c.RealIP(), UserAgent: c.Request().UserAgent(),
	})
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusCreated, dto.NewUser(owner))
}

// Login authenticates and sets the session cookie.
func (h *AuthHandler) Login(c echo.Context) error {
	var req dto.LoginRequest
	if err := middleware.Bind(c, &req); err != nil {
		return err
	}

	result, err := h.deps.Auth.Login(c.Request().Context(), service.LoginRequest{
		Username: req.Username, Password: req.Password, TOTPCode: req.TOTPCode,
		IPAddress: c.RealIP(), UserAgent: c.Request().UserAgent(),
	})
	if err != nil {
		// A pending second factor is a 200, not an error: the credentials were correct and the
		// client is expected to resubmit with a code (CLAUDE.md 6.5).
		if errors.Is(err, service.ErrMFARequired) {
			return c.JSON(http.StatusOK, dto.LoginResponse{MFARequired: true})
		}
		return translate(err)
	}

	h.setSessionCookie(c, result.Token, result.Session.AbsoluteExpiresAt)
	return c.JSON(http.StatusOK, dto.LoginResponse{
		UserID: result.User.ID, Username: result.User.Username, Role: string(result.User.Role),
		CSRFToken: result.CSRFToken, MustChangePassword: result.User.MustChangePassword,
	})
}

// Logout revokes the current session and clears the cookie.
func (h *AuthHandler) Logout(c echo.Context) error {
	p, err := principal(c)
	if err != nil {
		return err
	}
	if err := h.deps.Auth.Logout(c.Request().Context(), p.SessionID, actor(c)); err != nil {
		return translate(err)
	}
	h.clearSessionCookie(c)
	return c.JSON(http.StatusOK, dto.OK("Logged out."))
}

// LogoutAll revokes every session the user holds.
func (h *AuthHandler) LogoutAll(c echo.Context) error {
	p, err := principal(c)
	if err != nil {
		return err
	}
	if err := h.deps.Auth.LogoutAll(c.Request().Context(), p.UserID, actor(c)); err != nil {
		return translate(err)
	}
	h.clearSessionCookie(c)
	return c.JSON(http.StatusOK, dto.OK("All sessions revoked."))
}

// Session returns the current user, their permissions and the CSRF token.
func (h *AuthHandler) Session(c echo.Context) error {
	p, err := principal(c)
	if err != nil {
		return err
	}
	session, ok := middleware.SessionFrom(c)
	if !ok || session == nil {
		return translate(service.ErrSessionNotFound)
	}

	user, err := h.deps.User.Get(c.Request().Context(), p.UserID)
	if err != nil {
		return translate(err)
	}
	csrf, err := h.deps.Auth.CSRFTokenFor(c.Request().Context(), *session)
	if err != nil {
		return translate(err)
	}

	return c.JSON(http.StatusOK, dto.NewSessionResponse(user, *session, csrf))
}

// PasswordPolicy serves the rules so the client can preview them. Advisory only — the server
// always re-checks (CLAUDE.md 6.2).
func (h *AuthHandler) PasswordPolicy(c echo.Context) error {
	return c.JSON(http.StatusOK, h.deps.Auth.PasswordPolicy())
}

// ChangePassword updates the password, revokes other sessions and rotates this one.
func (h *AuthHandler) ChangePassword(c echo.Context) error {
	p, err := principal(c)
	if err != nil {
		return err
	}
	var req dto.ChangePasswordRequest
	if err := middleware.Bind(c, &req); err != nil {
		return err
	}

	token, csrf, err := h.deps.Auth.ChangePassword(c.Request().Context(),
		p.UserID, p.SessionID, req.CurrentPassword, req.NewPassword, actor(c))
	if err != nil {
		return translate(err)
	}

	// The cookie must be replaced in the same response: the old token was just invalidated, so a
	// client that kept it would be logged out on its next request (CLAUDE.md 13.8).
	session, _ := middleware.SessionFrom(c)
	expiry := time.Now().UTC().Add(12 * time.Hour)
	if session != nil {
		expiry = session.AbsoluteExpiresAt
	}
	h.setSessionCookie(c, token, expiry)

	return c.JSON(http.StatusOK, dto.LoginResponse{CSRFToken: csrf})
}

// SetupMFA begins TOTP enrolment.
func (h *AuthHandler) SetupMFA(c echo.Context) error {
	p, err := principal(c)
	if err != nil {
		return err
	}
	enrolment, err := h.deps.Auth.SetupMFA(c.Request().Context(), p.UserID, actor(c))
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.MFASetupResponse{
		Secret: enrolment.Secret, OTPAuthURI: enrolment.OTPAuthURI,
	})
}

// ConfirmMFA activates TOTP and returns the recovery codes, shown exactly once.
func (h *AuthHandler) ConfirmMFA(c echo.Context) error {
	p, err := principal(c)
	if err != nil {
		return err
	}
	var req dto.MFAConfirmRequest
	if err := middleware.Bind(c, &req); err != nil {
		return err
	}

	codes, err := h.deps.Auth.ConfirmMFA(c.Request().Context(), p.UserID, req.TOTPCode, actor(c))
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.RecoveryCodesResponse{
		RecoveryCodes: codes,
		Warning: "These codes are shown once and cannot be retrieved again. " +
			"Store them somewhere you can reach without this appliance.",
	})
}

// DisableMFA turns TOTP off, requiring both factors.
func (h *AuthHandler) DisableMFA(c echo.Context) error {
	p, err := principal(c)
	if err != nil {
		return err
	}
	var req dto.MFADisableRequest
	if err := middleware.Bind(c, &req); err != nil {
		return err
	}
	if err := h.deps.Auth.DisableMFA(c.Request().Context(),
		p.UserID, req.Password, req.TOTPCode, actor(c)); err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.OK("Multi-factor authentication disabled."))
}

// RegenerateRecoveryCodes issues a fresh set, voiding the old ones.
func (h *AuthHandler) RegenerateRecoveryCodes(c echo.Context) error {
	p, err := principal(c)
	if err != nil {
		return err
	}
	var req dto.MFADisableRequest // same shape: password + code
	if err := middleware.Bind(c, &req); err != nil {
		return err
	}

	codes, err := h.deps.Auth.RegenerateRecoveryCodes(c.Request().Context(),
		p.UserID, req.Password, req.TOTPCode, actor(c))
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.RecoveryCodesResponse{
		RecoveryCodes: codes,
		Warning:       "Your previous recovery codes are no longer valid.",
	})
}

// Recover resets a password with a single-use recovery code. Unauthenticated by necessity.
func (h *AuthHandler) Recover(c echo.Context) error {
	var req dto.RecoveryRequest
	if err := middleware.Bind(c, &req); err != nil {
		return err
	}
	if err := h.deps.Auth.Recover(c.Request().Context(),
		req.Username, req.RecoveryCode, req.NewPassword,
		c.RealIP(), c.Request().UserAgent()); err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.OK("Password reset. Sign in with your new password."))
}

// Roles serves the role to permission matrix so the UI can render permission-aware controls.
func (h *AuthHandler) Roles(c echo.Context) error {
	return c.JSON(http.StatusOK, dto.NewRoleMatrix())
}

// CreateRole is declared but not implemented: roles are static and versioned with the source
// (CLAUDE.md 6.3). Registering it as 501 makes that explicit in the OpenAPI document rather than
// leaving an undocumented 404 (DECISIONS.md A26).
func (h *AuthHandler) CreateRole(c echo.Context) error {
	return echo.NewHTTPError(http.StatusNotImplemented,
		"Roles are static and defined in code; they cannot be created at runtime.")
}

// setSessionCookie writes the session cookie.
//
// httpOnly keeps it away from scripts, SameSite=Lax blunts cross-site submission, and Secure is
// set outside development — localhost is exempt from the Secure requirement in every major
// browser, so requiring it in development would simply break the dev proxy (CLAUDE.md 6.2).
func (h *AuthHandler) setSessionCookie(c echo.Context, token string, expires time.Time) {
	c.SetCookie(&http.Cookie{
		Name:     auth.SessionCookieName,
		Value:    token,
		Path:     "/",
		Expires:  expires,
		HttpOnly: true,
		Secure:   !h.deps.Config.IsDevelopment(),
		SameSite: http.SameSiteLaxMode,
	})
}

func (h *AuthHandler) clearSessionCookie(c echo.Context) {
	c.SetCookie(&http.Cookie{
		Name:     auth.SessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   !h.deps.Config.IsDevelopment(),
		SameSite: http.SameSiteLaxMode,
	})
}
