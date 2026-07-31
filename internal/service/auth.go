package service

import (
	"context"
	"errors"
	"fmt"
	"time"

	"gorm.io/gorm"

	"security-hub/internal/auth"
	"security-hub/internal/config"
	"security-hub/internal/database"
	"security-hub/internal/models"
	"security-hub/internal/repository"
)

// AuthService implements CLAUDE.md 6.2: authentication, sessions, MFA and credential changes.
//
// One rule shapes every error path here: authentication failures return a single generic error
// regardless of cause. Whether the username exists, whether the password or the TOTP code was
// wrong, whether the account is locked or disabled — all of it collapses to ErrInvalidCredentials
// (CLAUDE.md 6.1, 10). Anything else is a username oracle.
type AuthService struct {
	deps     Deps
	sessions *auth.SessionManager
	totp     *auth.TOTPManager
	cfg      config.AuthConfig
}

func NewAuthService(deps Deps, sessions *auth.SessionManager, totp *auth.TOTPManager, cfg config.AuthConfig) *AuthService {
	return &AuthService{deps: deps, sessions: sessions, totp: totp, cfg: cfg}
}

var (
	// ErrInvalidCredentials is the only authentication failure a caller ever sees.
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrMFARequired        = errors.New("mfa code required")
	ErrSessionNotFound    = errors.New("session not found")
	ErrMFANotEnabled      = errors.New("mfa is not enabled")
	ErrMFAAlreadyEnabled  = errors.New("mfa is already enabled")
	ErrUserNotFound       = errors.New("user not found")
)

// LoginRequest is a login attempt.
type LoginRequest struct {
	Username  string
	Password  string
	TOTPCode  string
	IPAddress string
	UserAgent string
}

// LoginResult is either a established session or a demand for a second factor.
type LoginResult struct {
	MFARequired bool
	Token       string
	CSRFToken   string
	Session     models.Session
	User        models.User
}

// Login authenticates a user and establishes a session.
//
// The response time is padded to a constant floor before returning, on every path including
// failure (CLAUDE.md 6.2). Without it, a nonexistent username returns measurably faster than a
// real one with a wrong password, because only the latter pays for Argon2id — the generic error
// message would be undermined by the clock.
func (s *AuthService) Login(ctx context.Context, req LoginRequest) (LoginResult, error) {
	defer s.padTiming(time.Now())

	user, err := repository.GetUserByUsername(s.deps.DB.WithContext(ctx), normaliseUsername(req.Username))
	if err != nil {
		auth.VerifyDummyPassword(req.Password)
		s.auditLoginFailure(ctx, req, "", "unknown_username")
		return LoginResult{}, ErrInvalidCredentials
	}

	now := time.Now().UTC()
	if !user.CanAuthenticate(now) {
		auth.VerifyDummyPassword(req.Password)
		s.auditLoginFailure(ctx, req, user.ID, lockReason(user, now))
		return LoginResult{}, ErrInvalidCredentials
	}

	if err := auth.VerifyPassword(req.Password, user.PasswordHash); err != nil {
		if err := s.recordFailure(ctx, user); err != nil {
			return LoginResult{}, err
		}
		s.auditLoginFailure(ctx, req, user.ID, "bad_password")
		return LoginResult{}, ErrInvalidCredentials
	}

	// MFA. The password verified, so reporting that a code is needed discloses only that the
	// credentials were right — unavoidable, and accepted (DECISIONS.md A28).
	if user.TOTPEnabled {
		if req.TOTPCode == "" {
			return LoginResult{MFARequired: true}, ErrMFARequired
		}
		if err := s.totp.Verify(ctx, s.deps.DB.WithContext(ctx), user.ID, user.TOTPSecret, req.TOTPCode); err != nil {
			// A wrong code counts as one failed attempt, exactly like a wrong password, and
			// returns the same generic error.
			if err := s.recordFailure(ctx, user); err != nil {
				return LoginResult{}, err
			}
			s.auditLoginFailure(ctx, req, user.ID, "bad_totp")
			return LoginResult{}, ErrInvalidCredentials
		}
	}

	var result LoginResult
	err = database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		issued, err := s.sessions.Issue(txCtx, user.ID, req.IPAddress, req.UserAgent)
		if err != nil {
			return err
		}
		if err := repository.CreateSession(tx, &issued.Session); err != nil {
			return fmt.Errorf("create session: %w", err)
		}

		// Transparent rehash: parameters can be raised later without forcing a password reset.
		if auth.NeedsRehash(user.PasswordHash) {
			if rehashed, err := auth.HashPassword(req.Password); err == nil {
				user.PasswordHash = rehashed
			}
		}
		user.FailedLoginCount = 0
		user.LockedUntil = nil
		user.LastLoginAt = &now
		user.LastLoginIP = req.IPAddress
		if err := repository.UpdateUser(tx, &user); err != nil {
			return fmt.Errorf("update login state: %w", err)
		}

		result = LoginResult{
			Token: issued.Token, CSRFToken: issued.CSRFToken,
			Session: issued.Session, User: user,
		}

		_, err = s.deps.Audit.Append(txCtx, tx, auth.Entry{
			Action: "auth.login", ResourceType: "session", ResourceID: issued.Session.ID,
			Result: models.AuditSuccess,
		}.WithActor(actorFor(user, issued.Session.ID, req.IPAddress, req.UserAgent)))
		return err
	})
	if err != nil {
		return LoginResult{}, err
	}
	return result, nil
}

// Logout revokes the current session.
func (s *AuthService) Logout(ctx context.Context, sessionID string, actor auth.Actor) error {
	return database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		if err := repository.RevokeSession(tx, sessionID, models.RevokedLogout); err != nil {
			return translateNotFound(err, ErrSessionNotFound)
		}
		_, err := s.deps.Audit.Append(txCtx, tx, auth.Entry{
			Action: "auth.logout", ResourceType: "session", ResourceID: sessionID,
			Result: models.AuditSuccess,
		}.WithActor(actor))
		return err
	})
}

// LogoutAll revokes every session the user holds, including the current one.
func (s *AuthService) LogoutAll(ctx context.Context, userID string, actor auth.Actor) error {
	return database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		if err := repository.RevokeAllForUser(tx, userID, "", models.RevokedLogoutAll); err != nil {
			return fmt.Errorf("revoke sessions: %w", err)
		}
		_, err := s.deps.Audit.Append(txCtx, tx, auth.Entry{
			Action: "auth.logout_all", ResourceType: "user", ResourceID: userID,
			Result: models.AuditSuccess,
		}.WithActor(actor))
		return err
	})
}

// Authenticate resolves a session token into its session and user, sliding the idle window.
//
// This is what the authn middleware calls on every request. The token is looked up by hash, never
// by value, so the database never holds anything that could be replayed if disclosed.
func (s *AuthService) Authenticate(ctx context.Context, token string) (models.Session, models.User, error) {
	db := s.deps.DB.WithContext(ctx)

	session, err := repository.GetSessionByTokenHash(db, auth.HashToken(token))
	if err != nil {
		return models.Session{}, models.User{}, ErrInvalidCredentials
	}

	now := time.Now().UTC()
	refreshed, err := s.sessions.Validate(session, now)
	if err != nil {
		// An expired session is revoked so it cannot linger as a valid-looking row, and the event
		// is auditable (CLAUDE.md 6.4 lists auth.session_expired).
		if errors.Is(err, auth.ErrSessionExpired) {
			_ = repository.RevokeSession(db, session.ID, models.RevokedExpired)
		}
		return models.Session{}, models.User{}, ErrInvalidCredentials
	}

	user, err := repository.GetUser(db, session.UserID)
	if err != nil || !user.CanAuthenticate(now) {
		// The account was disabled or deleted while the session was live; the session must stop
		// working immediately rather than at its next expiry.
		return models.Session{}, models.User{}, ErrInvalidCredentials
	}

	// Slide the idle window. This is a write on every request, which the single connection makes
	// cheap enough, and it is what makes the idle timeout mean "inactive" rather than "old".
	session.LastActiveAt = now
	session.IdleExpiresAt = refreshed
	if err := db.Model(&models.Session{}).Where("id = ?", session.ID).
		Updates(map[string]any{"last_active_at": now, "idle_expires_at": refreshed}).Error; err != nil {
		return models.Session{}, models.User{}, fmt.Errorf("refresh session: %w", err)
	}

	return session, user, nil
}

// CSRFTokenFor returns the token GET /auth/session must hand back (DECISIONS.md A14).
func (s *AuthService) CSRFTokenFor(ctx context.Context, session models.Session) (string, error) {
	return s.sessions.DeriveCSRFToken(ctx, session.ID, session.CSRFEpoch)
}

// VerifyCSRF checks a presented token against its session.
func (s *AuthService) VerifyCSRF(ctx context.Context, session models.Session, presented string) error {
	return s.sessions.VerifyCSRFToken(ctx, session, presented)
}

// ChangePassword updates a password and rotates every credential that depended on it.
//
// Three things happen together, and CLAUDE.md 6.2/13.8 require all three: the password changes,
// *other* sessions are revoked, and the current session's token is rotated. Revoking the current
// session too would log the user out of the request they are making; leaving it unrotated would
// let a token captured before the change survive it.
func (s *AuthService) ChangePassword(ctx context.Context, userID, sessionID, currentPassword, newPassword string, actor auth.Actor) (newToken, newCSRF string, err error) {
	err = database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		user, err := repository.GetUser(tx, userID)
		if err != nil {
			return translateNotFound(err, ErrUserNotFound)
		}
		if err := auth.VerifyPassword(currentPassword, user.PasswordHash); err != nil {
			return ErrInvalidCredentials
		}
		if err := auth.ValidatePassword(newPassword, s.cfg.PasswordMinLength, s.cfg.PasswordMaxLength); err != nil {
			s.auditPolicyViolation(txCtx, tx, actor, userID)
			return err
		}

		hash, err := auth.HashPassword(newPassword)
		if err != nil {
			return fmt.Errorf("hash password: %w", err)
		}
		user.PasswordHash = hash
		user.PasswordAlgo = auth.PasswordAlgoArgon2id
		user.PasswordChangedAt = time.Now().UTC()
		user.MustChangePassword = false
		if err := repository.UpdateUser(tx, &user); err != nil {
			return fmt.Errorf("update password: %w", err)
		}

		if err := repository.RevokeAllForUser(tx, userID, sessionID, models.RevokedPasswordChange); err != nil {
			return fmt.Errorf("revoke other sessions: %w", err)
		}

		session, err := repository.GetSession(tx, sessionID)
		if err != nil {
			return translateNotFound(err, ErrSessionNotFound)
		}
		token, csrf, err := s.sessions.Rotate(txCtx, &session)
		if err != nil {
			return err
		}
		if err := tx.Model(&models.Session{}).Where("id = ?", sessionID).
			Updates(map[string]any{
				"token_hash":      session.TokenHash,
				"csrf_token_hash": session.CSRFTokenHash,
				"csrf_epoch":      session.CSRFEpoch,
			}).Error; err != nil {
			return fmt.Errorf("rotate session: %w", err)
		}
		newToken, newCSRF = token, csrf

		_, err = s.deps.Audit.Append(txCtx, tx, auth.Entry{
			Action: "password.change", ResourceType: "user", ResourceID: userID,
			Result: models.AuditSuccess,
		}.WithActor(actor))
		return err
	})
	return newToken, newCSRF, err
}

// SetupMFA begins TOTP enrolment. Enrolment is two-phase: the secret is issued here but MFA only
// becomes active once ConfirmMFA verifies a live code (CLAUDE.md 6.2), so a user cannot lock
// themselves out with a secret they failed to scan.
func (s *AuthService) SetupMFA(ctx context.Context, userID string, actor auth.Actor) (auth.Enrolment, error) {
	var enrolment auth.Enrolment

	err := database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		user, err := repository.GetUser(tx, userID)
		if err != nil {
			return translateNotFound(err, ErrUserNotFound)
		}
		if user.TOTPEnabled {
			return ErrMFAAlreadyEnabled
		}

		enrolment, err = s.totp.Enrol(txCtx, user.Username)
		if err != nil {
			return err
		}
		user.TOTPSecret = enrolment.EncryptedSecret
		user.TOTPEnabled = false // still pending confirmation
		if err := repository.UpdateUser(tx, &user); err != nil {
			return fmt.Errorf("store pending totp secret: %w", err)
		}

		_, err = s.deps.Audit.Append(txCtx, tx, auth.Entry{
			Action: "mfa.setup", ResourceType: "user", ResourceID: userID,
			Result: models.AuditSuccess,
		}.WithActor(actor))
		return err
	})
	return enrolment, err
}

// ConfirmMFA activates TOTP and issues recovery codes, shown exactly once.
func (s *AuthService) ConfirmMFA(ctx context.Context, userID, code string, actor auth.Actor) ([]string, error) {
	var codes []string

	err := database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		user, err := repository.GetUser(tx, userID)
		if err != nil {
			return translateNotFound(err, ErrUserNotFound)
		}
		if user.TOTPEnabled {
			return ErrMFAAlreadyEnabled
		}
		if user.TOTPSecret == "" {
			return ErrMFANotEnabled
		}
		if err := s.totp.Verify(txCtx, tx, userID, user.TOTPSecret, code); err != nil {
			return ErrInvalidCredentials
		}

		now := time.Now().UTC()
		user.TOTPEnabled = true
		user.TOTPConfirmedAt = &now
		if err := repository.UpdateUser(tx, &user); err != nil {
			return fmt.Errorf("enable mfa: %w", err)
		}

		plain, records, err := auth.GenerateRecoveryCodes(userID)
		if err != nil {
			return err
		}
		// Any codes from a previous enrolment are void.
		if err := tx.Where("user_id = ?", userID).Delete(&models.RecoveryCode{}).Error; err != nil {
			return fmt.Errorf("clear old recovery codes: %w", err)
		}
		for i := range records {
			if err := tx.Create(&records[i]).Error; err != nil {
				return fmt.Errorf("store recovery code: %w", err)
			}
		}
		codes = plain

		_, err = s.deps.Audit.Append(txCtx, tx, auth.Entry{
			Action: "mfa.confirm", ResourceType: "user", ResourceID: userID,
			Result: models.AuditSuccess,
		}.WithActor(actor))
		return err
	})
	return codes, err
}

// DisableMFA turns TOTP off. It requires both the password and a live code: disabling a second
// factor is itself a privileged act, and a hijacked session must not be able to do it alone.
func (s *AuthService) DisableMFA(ctx context.Context, userID, password, code string, actor auth.Actor) error {
	return database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		user, err := repository.GetUser(tx, userID)
		if err != nil {
			return translateNotFound(err, ErrUserNotFound)
		}
		if !user.TOTPEnabled {
			return ErrMFANotEnabled
		}
		if err := auth.VerifyPassword(password, user.PasswordHash); err != nil {
			return ErrInvalidCredentials
		}
		if err := s.totp.Verify(txCtx, tx, userID, user.TOTPSecret, code); err != nil {
			return ErrInvalidCredentials
		}

		user.TOTPEnabled = false
		user.TOTPSecret = ""
		user.TOTPConfirmedAt = nil
		if err := repository.UpdateUser(tx, &user); err != nil {
			return fmt.Errorf("disable mfa: %w", err)
		}
		if err := tx.Where("user_id = ?", userID).Delete(&models.RecoveryCode{}).Error; err != nil {
			return fmt.Errorf("clear recovery codes: %w", err)
		}

		_, err = s.deps.Audit.Append(txCtx, tx, auth.Entry{
			Action: "mfa.disable", ResourceType: "user", ResourceID: userID,
			Result: models.AuditSuccess,
		}.WithActor(actor))
		return err
	})
}

// RegenerateRecoveryCodes issues a fresh set, voiding the old ones.
func (s *AuthService) RegenerateRecoveryCodes(ctx context.Context, userID, password, code string, actor auth.Actor) ([]string, error) {
	var codes []string

	err := database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		user, err := repository.GetUser(tx, userID)
		if err != nil {
			return translateNotFound(err, ErrUserNotFound)
		}
		if !user.TOTPEnabled {
			return ErrMFANotEnabled
		}
		if err := auth.VerifyPassword(password, user.PasswordHash); err != nil {
			return ErrInvalidCredentials
		}
		if err := s.totp.Verify(txCtx, tx, userID, user.TOTPSecret, code); err != nil {
			return ErrInvalidCredentials
		}

		plain, records, err := auth.GenerateRecoveryCodes(userID)
		if err != nil {
			return err
		}
		if err := tx.Where("user_id = ?", userID).Delete(&models.RecoveryCode{}).Error; err != nil {
			return fmt.Errorf("clear old recovery codes: %w", err)
		}
		for i := range records {
			if err := tx.Create(&records[i]).Error; err != nil {
				return fmt.Errorf("store recovery code: %w", err)
			}
		}
		codes = plain

		_, err = s.deps.Audit.Append(txCtx, tx, auth.Entry{
			Action: "mfa.recovery_codes_regenerated", ResourceType: "user", ResourceID: userID,
			Result: models.AuditSuccess,
		}.WithActor(actor))
		return err
	})
	return codes, err
}

// Recover resets a password using a single-use recovery code.
//
// This is the offline account-recovery path: no email, because there may be no internet
// (CLAUDE.md 6.2). Every failure mode returns the generic error, and the timing floor applies, for
// the same reason it does on login.
func (s *AuthService) Recover(ctx context.Context, username, recoveryCode, newPassword, ip, userAgent string) error {
	defer s.padTiming(time.Now())

	return database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		user, err := repository.GetUserByUsername(tx, normaliseUsername(username))
		if err != nil {
			auth.VerifyDummyPassword(recoveryCode)
			return ErrInvalidCredentials
		}
		if err := auth.ValidatePassword(newPassword, s.cfg.PasswordMinLength, s.cfg.PasswordMaxLength); err != nil {
			return err
		}
		if err := auth.ConsumeRecoveryCode(tx, user.ID, recoveryCode); err != nil {
			return ErrInvalidCredentials
		}

		hash, err := auth.HashPassword(newPassword)
		if err != nil {
			return fmt.Errorf("hash password: %w", err)
		}
		user.PasswordHash = hash
		user.PasswordAlgo = auth.PasswordAlgoArgon2id
		user.PasswordChangedAt = time.Now().UTC()
		user.MustChangePassword = false
		// Recovery clears a lockout: the whole point is to restore access to the rightful owner,
		// and leaving them locked out would defeat it.
		user.FailedLoginCount = 0
		user.LockedUntil = nil
		if err := repository.UpdateUser(tx, &user); err != nil {
			return fmt.Errorf("reset password: %w", err)
		}

		// Every existing session dies: recovery implies the account may have been compromised.
		if err := repository.RevokeAllForUser(tx, user.ID, "", models.RevokedPasswordChange); err != nil {
			return fmt.Errorf("revoke sessions: %w", err)
		}

		_, err = s.deps.Audit.Append(txCtx, tx, auth.Entry{
			Action: "mfa.recovery_code_used", ResourceType: "user", ResourceID: user.ID,
			Result: models.AuditSuccess,
		}.WithActor(auth.Actor{
			UserID: &user.ID, Username: user.Username, Role: string(user.Role),
			IPAddress: ip, UserAgent: userAgent,
		}))
		return err
	})
}

// PasswordPolicy describes the rules for GET /auth/password-policy.
func (s *AuthService) PasswordPolicy() auth.PasswordPolicy {
	return auth.PolicyFor(s.cfg.PasswordMinLength, s.cfg.PasswordMaxLength)
}

// recordFailure applies CLAUDE.md 6.2's per-account brute-force controls.
//
// The lockout auto-expires deliberately: a permanent lock would turn the login form into a
// denial-of-service vector against the household's own administrator, who has no support desk to
// call.
func (s *AuthService) recordFailure(ctx context.Context, user models.User) error {
	user.FailedLoginCount++

	if user.FailedLoginCount >= s.cfg.LockoutThreshold {
		until := time.Now().UTC().Add(time.Duration(s.cfg.LockoutMinutes) * time.Minute)
		user.LockedUntil = &until
	}

	db := s.deps.DB.WithContext(ctx)
	return db.Model(&models.User{}).Where("id = ?", user.ID).Updates(map[string]any{
		"failed_login_count": user.FailedLoginCount,
		"locked_until":       user.LockedUntil,
	}).Error
}

// BackoffFor returns how long a caller should be delayed after n failures, per CLAUDE.md 6.2's
// exponential backoff from the third failure. It is exposed so the handler can apply it without
// reimplementing the schedule.
func (s *AuthService) BackoffFor(failures int) time.Duration {
	if failures < s.cfg.BackoffAfterFailures {
		return 0
	}
	// 1s, 2s, 4s, ... capped so a wrong guess never blocks a request thread indefinitely.
	shift := failures - s.cfg.BackoffAfterFailures
	if shift > 5 {
		shift = 5
	}
	return time.Duration(1<<shift) * time.Second
}

// padTiming sleeps until the configured floor has elapsed since start.
//
// It runs after the rate limiter, never before: padding applied to an unlimited request stream
// would be a resource-exhaustion amplifier rather than a defence (DECISIONS.md A29).
func (s *AuthService) padTiming(start time.Time) {
	floor := time.Duration(s.cfg.LoginTimingFloorMS) * time.Millisecond
	if elapsed := time.Since(start); elapsed < floor {
		time.Sleep(floor - elapsed)
	}
}

func (s *AuthService) auditLoginFailure(ctx context.Context, req LoginRequest, userID, reason string) {
	var actorID *string
	if userID != "" {
		actorID = &userID
	}
	details, err := auth.CanonicalJSON(map[string]any{"reason": reason})
	if err != nil {
		return
	}
	// Best-effort: a failure to record must not turn a rejected login into a 500, but the reason
	// is recorded here even though it is never returned to the caller — that asymmetry is the
	// point of an audit log.
	_, _ = s.deps.Audit.Append(ctx, s.deps.DB.WithContext(ctx), auth.Entry{
		Action: "auth.login", ResourceType: "session", ResourceID: "",
		Result: models.AuditFailure, Details: details,
	}.WithActor(auth.Actor{
		UserID: actorID, Username: normaliseUsername(req.Username),
		IPAddress: req.IPAddress, UserAgent: req.UserAgent,
	}))
}

func (s *AuthService) auditPolicyViolation(ctx context.Context, tx *gorm.DB, actor auth.Actor, userID string) {
	_, _ = s.deps.Audit.Append(ctx, tx, auth.Entry{
		Action: "password.policy_violation", ResourceType: "user", ResourceID: userID,
		Result: models.AuditFailure,
	}.WithActor(actor))
}

// lockReason names why an account could not authenticate, for the audit log only. It is never
// returned to the caller.
func lockReason(user models.User, now time.Time) string {
	switch {
	case user.IsLockedAt(now):
		return "locked_out"
	case user.Status == models.UserDisabled:
		return "account_disabled"
	default:
		return "account_not_active"
	}
}

func actorFor(user models.User, sessionID, ip, userAgent string) auth.Actor {
	id := user.ID
	sid := sessionID
	return auth.Actor{
		UserID: &id, Username: user.Username, Role: string(user.Role),
		SessionID: &sid, IPAddress: ip, UserAgent: userAgent,
	}
}

// AuditDenial records an authz.denied entry for a rejected request.
//
// CLAUDE.md 6.4 requires every 403 to be audited with the required permission in Details, and 13.6
// asserts it: without this the audit log would show which actions succeeded but never which were
// attempted and refused, which is exactly the pattern an intrusion produces.
//
// Best-effort by design — a failure to write must not turn a correct 403 into a 500.
func (s *AuthService) AuditDenial(ctx context.Context, actor auth.Actor, details string) {
	_, _ = s.deps.Audit.Append(ctx, s.deps.DB.WithContext(ctx), auth.Entry{
		Action:       "authz.denied",
		ResourceType: "permission",
		Result:       models.AuditDenied,
		Details:      details,
	}.WithActor(actor))
}
