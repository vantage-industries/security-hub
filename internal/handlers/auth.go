package handlers

import (
	"errors"
	"net/http"
	"time"

	"github.com/labstack/echo/v4"

	"security-hub/internal/apierr"
	"security-hub/internal/auth"
	"security-hub/internal/dto"
	"security-hub/internal/middleware"
	"security-hub/internal/service"
)

type AuthHandler struct {
	deps Deps
}

func NewAuthHandler(deps Deps) *AuthHandler { return &AuthHandler{deps: deps} }

// @Summary		Report whether the appliance needs bootstrapping
// @Description	Unauthenticated. The one endpoint a client can always reach: it tells the UI whether to show the
// @Description	bootstrap screen or the login screen.
// @Tags			setup
// @Produce		json
// @Success		200	{object}	dto.SetupStatusResponse
// @Router			/setup/status [get]
func (h *AuthHandler) SetupStatus(c echo.Context) error {
	required, err := h.deps.Setup.IsSetupRequired(c.Request().Context())
	if err != nil {
		return translate(err)
	}
	resp := dto.SetupStatusResponse{
		SetupRequired: required,
		TurnOn:        true,
	}
	if h.deps.System != nil {
		devCount, ip, turnOn, err := h.deps.System.GetDisplayInfo(c.Request().Context())
		if err == nil {
			resp.ConnectedDevices = devCount
			resp.IPAddress = ip
			resp.TurnOn = turnOn
		}
	}
	return c.JSON(http.StatusOK, resp)
}

// @Summary		Create the first owner account
// @Description	Unauthenticated, and usable exactly once. Requires the one-time setup token printed to stdout and the
// @Description	system console at boot, so bootstrapping demands physical or serial access to the hub.
// @Description	No default credentials exist; this is the only way an owner account is ever created.
// @Description	Returns 409 setup_already_completed once an owner exists.
// @Tags			setup
// @Accept			json
// @Produce		json
// @Param			request	body		dto.BootstrapRequest	true	"Setup token and the owner's credentials"
// @Success		201		{object}	dto.User
// @Failure		400		{object}	dto.ErrorResponse	"invalid_setup_token, weak_password or validation_failed"
// @Failure		409		{object}	dto.ErrorResponse	"setup_already_completed"
// @Router			/setup/bootstrap [post]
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

// @Summary		Authenticate and open a session
// @Description	Unauthenticated. On success sets the httpOnly `sh_session` cookie and returns the CSRF token, so the
// @Description	client can issue its first state-changing request without a further round trip.
// @Description
// @Description	When the account has TOTP enrolled and no code was supplied, the response is **200** with
// @Description	`mfa_required: true` and no cookie; the client resubmits all three fields. Every failure — unknown
// @Description	username, wrong password, wrong code, locked or disabled account — returns the same
// @Description	`401 invalid_credentials`, and the response time is padded to a constant floor, so neither the body nor
// @Description	the timing discloses which one it was.
// @Description
// @Description	Rate limited per IP: 10 attempts per minute and 60 per hour.
// @Tags			auth
// @Accept			json
// @Produce		json
// @Param			request	body		dto.LoginRequest	true	"Credentials, with the TOTP code when enrolled"
// @Success		200		{object}	dto.LoginResponse	"Signed in, or mfa_required when a second factor is pending"
// @Header			200		{string}	Set-Cookie			"sh_session=<token>; HttpOnly; SameSite=Lax"
// @Failure		401		{object}	dto.ErrorResponse			"invalid_credentials"
// @Failure		429		{object}	dto.ErrorResponse			"rate_limited"
// @Router			/auth/login [post]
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

// @Summary		Revoke the current session
// @Description	Requires a session; no permission. The session row is marked revoked, never reused, and the cookie is
// @Description	cleared in the same response.
// @Tags			auth
// @Produce		json
// @Success		200	{object}	dto.MessageResponse
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse	"csrf_token_invalid"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/auth/logout [post]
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

// @Summary		Revoke every session this user holds
// @Description	Requires a session; no permission. Signs the user out everywhere, including the calling client.
// @Tags			auth
// @Produce		json
// @Success		200	{object}	dto.MessageResponse
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse	"csrf_token_invalid"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/auth/logout-all [post]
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

// @Summary		Describe the current session
// @Description	Requires a session; no permission. Returns the user, the resolved permission list and the CSRF token
// @Description	for this session.
// @Description
// @Description	The permission list is a **rendering hint only** — it exists so the UI can hide controls the user
// @Description	cannot use. It is never authority: the server re-resolves permissions from the role on every request.
// @Tags			auth
// @Produce		json
// @Success		200	{object}	dto.SessionResponse
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Security		CookieAuth
// @Router			/auth/session [get]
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

// @Summary		Describe the password policy
// @Description	Unauthenticated: it is needed on the login and bootstrap screens, where no session exists.
// @Description	Advisory only — the server enforces the policy regardless of what the client did with this.
// @Tags			auth
// @Produce		json
// @Success		200	{object}	auth.PasswordPolicy
// @Router			/auth/password-policy [get]
func (h *AuthHandler) PasswordPolicy(c echo.Context) error {
	return c.JSON(http.StatusOK, h.deps.Auth.PasswordPolicy())
}

// @Summary		Change your own password
// @Description	Requires a session; no permission. Verifies the current password, then revokes **all other** sessions
// @Description	of this user and rotates the calling session's token — a privilege change never reuses a token.
// @Description	The replacement cookie and a fresh CSRF token come back in the same response, so the caller stays
// @Description	signed in while every other client is signed out.
// @Tags			auth
// @Accept			json
// @Produce		json
// @Param			request	body		dto.ChangePasswordRequest	true	"Current and new password"
// @Success		200		{object}	dto.LoginResponse			"Carries the rotated CSRF token"
// @Header			200		{string}	Set-Cookie					"sh_session=<rotated token>; HttpOnly; SameSite=Lax"
// @Failure		400		{object}	dto.ErrorResponse					"weak_password or validation_failed"
// @Failure		401		{object}	dto.ErrorResponse					"invalid_credentials or unauthenticated"
// @Failure		403		{object}	dto.ErrorResponse					"csrf_token_invalid"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/auth/password [post]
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

	session, _ := middleware.SessionFrom(c)
	expiry := time.Now().UTC().Add(12 * time.Hour)
	if session != nil {
		expiry = session.AbsoluteExpiresAt
	}
	h.setSessionCookie(c, token, expiry)

	return c.JSON(http.StatusOK, dto.LoginResponse{CSRFToken: csrf})
}

// @Summary		Begin TOTP enrolment
// @Description	Requires a session; no permission. Returns the shared secret and an `otpauth://` URI for an
// @Description	authenticator app. Enrolment is two-phase: MFA does **not** become active until
// @Description	POST /auth/mfa/confirm verifies a live code, so a client that never finishes cannot lock the user out.
// @Description	The secret is stored encrypted at rest with a device-local key.
// @Tags			auth
// @Produce		json
// @Success		200	{object}	dto.MFASetupResponse
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse	"csrf_token_invalid"
// @Failure		409	{object}	dto.ErrorResponse	"mfa_already_enabled"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/auth/mfa/setup [post]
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

// @Summary		Activate TOTP and issue recovery codes
// @Description	Requires a session; no permission. Verifies a live code, activates MFA, rotates the session token, and
// @Description	returns 10 single-use recovery codes.
// @Description
// @Description	The codes are **shown exactly once**: only their Argon2id hashes are stored, so they cannot be
// @Description	re-displayed. They are the offline recovery path — this appliance has no email-based reset and may have
// @Description	no internet at all.
// @Tags			auth
// @Accept			json
// @Produce		json
// @Param			request	body		dto.MFAConfirmRequest		true	"A live TOTP code"
// @Success		200		{object}	dto.RecoveryCodesResponse	"Recovery codes, shown once"
// @Failure		401		{object}	dto.ErrorResponse					"invalid_credentials or unauthenticated"
// @Failure		403		{object}	dto.ErrorResponse					"csrf_token_invalid"
// @Failure		409		{object}	dto.ErrorResponse					"mfa_already_enabled"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/auth/mfa/confirm [post]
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

// @Summary		Disable TOTP
// @Description	Requires a session; no permission. Both factors are required: turning off a second factor is itself a
// @Description	privileged act, so a stolen session alone cannot weaken the account. Outstanding recovery codes are
// @Description	voided along with the secret.
// @Tags			auth
// @Accept			json
// @Produce		json
// @Param			request	body		dto.MFADisableRequest	true	"Password and a live TOTP code"
// @Success		200		{object}	dto.MessageResponse
// @Failure		401		{object}	dto.ErrorResponse	"invalid_credentials or unauthenticated"
// @Failure		403		{object}	dto.ErrorResponse	"csrf_token_invalid"
// @Failure		409		{object}	dto.ErrorResponse	"mfa_not_enabled"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/auth/mfa/disable [post]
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

// @Summary		Regenerate the recovery codes
// @Description	Requires a session; no permission. Both factors are required. Issues 10 fresh single-use codes and
// @Description	voids every previous one, so a set that may have been seen by someone else stops working immediately.
// @Description	Like enrolment, the new codes are shown exactly once.
// @Tags			auth
// @Accept			json
// @Produce		json
// @Param			request	body		dto.MFADisableRequest		true	"Password and a live TOTP code"
// @Success		200		{object}	dto.RecoveryCodesResponse	"Fresh codes, shown once"
// @Failure		401		{object}	dto.ErrorResponse					"invalid_credentials or unauthenticated"
// @Failure		403		{object}	dto.ErrorResponse					"csrf_token_invalid"
// @Failure		409		{object}	dto.ErrorResponse					"mfa_not_enabled"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/auth/mfa/recovery-codes [post]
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

// @Summary		Reset a password with a recovery code
// @Description	Unauthenticated by necessity — a user who cannot sign in cannot hold a session. This is the offline
// @Description	recovery path: there is no email-based reset anywhere in this product, because the appliance may have
// @Description	no internet.
// @Description
// @Description	The code is single-use and is consumed whether or not the new password is accepted. Every failure
// @Description	returns the same `401 invalid_credentials`. Rate limited per IP alongside /auth/login.
// @Tags			auth
// @Accept			json
// @Produce		json
// @Param			request	body		dto.RecoveryRequest	true	"Username, one recovery code and the new password"
// @Success		200		{object}	dto.MessageResponse
// @Failure		400		{object}	dto.ErrorResponse	"weak_password or validation_failed"
// @Failure		401		{object}	dto.ErrorResponse	"invalid_credentials"
// @Failure		429		{object}	dto.ErrorResponse	"rate_limited"
// @Router			/auth/recovery [post]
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

// @Summary		Get the role to permission matrix
// @Description	Requires a session; no permission. The mapping lives in code and is versioned with the source — it is
// @Description	not editable at runtime. It is exposed read-only so the UI can render permission-aware controls, and
// @Description	is a rendering hint rather than authority.
// @Tags			users
// @Produce		json
// @Success		200	{object}	dto.RoleMatrixResponse
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Security		CookieAuth
// @Router			/roles [get]
func (h *AuthHandler) Roles(c echo.Context) error {
	return c.JSON(http.StatusOK, dto.NewRoleMatrix())
}

// @Summary		Create a role — not implemented
// @Description	Requires `user:write`. Always returns **501**. Roles are static and defined in code, so there is
// @Description	nothing to create; the route exists so that fact is explicit in this document rather than surfacing as
// @Description	an undocumented 404.
// @Tags			users
// @Produce		json
// @Success		501	{object}	dto.ErrorResponse	"not_implemented"
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse	"permission_denied or csrf_token_invalid"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/roles [post]
func (h *AuthHandler) CreateRole(c echo.Context) error {
	return apierr.New(http.StatusNotImplemented, apierr.CodeNotImplemented,
		"Roles are static and defined in code; they cannot be created at runtime.")
}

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
