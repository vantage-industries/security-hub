package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"gorm.io/gorm"

	"security-hub/internal/auth"
	"security-hub/internal/config"
	"security-hub/internal/database"
	"security-hub/internal/models"
	"security-hub/internal/repository"
)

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
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrMFARequired        = errors.New("mfa code required")
	ErrSessionNotFound    = errors.New("session not found")
	ErrMFANotEnabled      = errors.New("mfa is not enabled")
	ErrMFAAlreadyEnabled  = errors.New("mfa is already enabled")
	ErrUserNotFound       = errors.New("user not found")
)

type LoginRequest struct {
	Username  string
	Password  string
	TOTPCode  string
	IPAddress string
	UserAgent string
}
type LoginResult struct {
	MFARequired bool
	Token       string
	CSRFToken   string
	Session     models.Session
	User        models.User
}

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

	if user.TOTPEnabled {
		if req.TOTPCode == "" {
			return LoginResult{MFARequired: true}, ErrMFARequired
		}
		if err := s.totp.Verify(ctx, s.deps.DB.WithContext(ctx), user.ID, user.TOTPSecret, req.TOTPCode); err != nil {
			if err := s.recordFailure(ctx, user); err != nil {
				return LoginResult{}, err
			}
			s.auditLoginFailure(ctx, req, user.ID, totpFailureReason(ctx, err))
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

func (s *AuthService) Authenticate(ctx context.Context, token string) (models.Session, models.User, error) {
	db := s.deps.DB.WithContext(ctx)

	session, err := repository.GetSessionByTokenHash(db, auth.HashToken(token))
	if err != nil {
		return models.Session{}, models.User{}, ErrInvalidCredentials
	}

	now := time.Now().UTC()
	refreshed, err := s.sessions.Validate(session, now)
	if err != nil {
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
	session.LastActiveAt = now
	session.IdleExpiresAt = refreshed
	if err := db.Model(&models.Session{}).Where("id = ?", session.ID).
		Updates(map[string]any{"last_active_at": now, "idle_expires_at": refreshed}).Error; err != nil {
		return models.Session{}, models.User{}, fmt.Errorf("refresh session: %w", err)
	}

	return session, user, nil
}

func (s *AuthService) CSRFTokenFor(ctx context.Context, session models.Session) (string, error) {
	return s.sessions.DeriveCSRFToken(ctx, session.ID, session.CSRFEpoch)
}

func (s *AuthService) VerifyCSRF(ctx context.Context, session models.Session, presented string) error {
	return s.sessions.VerifyCSRFToken(ctx, session, presented)
}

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
		user.TOTPEnabled = false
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
		user.FailedLoginCount = 0
		user.LockedUntil = nil
		if err := repository.UpdateUser(tx, &user); err != nil {
			return fmt.Errorf("reset password: %w", err)
		}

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

func (s *AuthService) PasswordPolicy() auth.PasswordPolicy {
	return auth.PolicyFor(s.cfg.PasswordMinLength, s.cfg.PasswordMaxLength)
}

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

func (s *AuthService) BackoffFor(failures int) time.Duration {
	if failures < s.cfg.BackoffAfterFailures {
		return 0
	}
	shift := failures - s.cfg.BackoffAfterFailures
	if shift > 5 {
		shift = 5
	}
	return time.Duration(1<<shift) * time.Second
}

func (s *AuthService) padTiming(start time.Time) {
	floor := time.Duration(s.cfg.LoginTimingFloorMS) * time.Millisecond
	if elapsed := time.Since(start); elapsed < floor {
		time.Sleep(floor - elapsed)
	}
}

func totpFailureReason(ctx context.Context, err error) string {
	var skew auth.ClockSkewError
	switch {
	case errors.As(err, &skew):
		slog.ErrorContext(ctx, "auth: totp rejected because the appliance clock is wrong; the "+
			"code verifies at another time, so every enrolled authenticator is failing",
			"offset", skew.Offset.String(), "system_time", time.Now().UTC().Format(time.RFC3339))
		return "totp_clock_skew"
	case errors.Is(err, auth.ErrTOTPSecret):
		slog.ErrorContext(ctx, "auth: stored totp secret could not be decrypted; the device key "+
			"has changed, so no enrolled authenticator can work until users re-enrol",
			"error", err)
		return "totp_secret_undecryptable"
	case errors.Is(err, auth.ErrTOTPStore):
		slog.ErrorContext(ctx, "auth: totp replay store is unwritable; codes cannot be spent",
			"error", err)
		return "totp_store_unavailable"
	case errors.Is(err, auth.ErrTOTPReplayed):
		return "totp_replayed"
	default:
		return "bad_totp"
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

func (s *AuthService) AuditDenial(ctx context.Context, actor auth.Actor, details string) {
	_, _ = s.deps.Audit.Append(ctx, s.deps.DB.WithContext(ctx), auth.Entry{
		Action:       "authz.denied",
		ResourceType: "permission",
		Result:       models.AuditDenied,
		Details:      details,
	}.WithActor(actor))
}
