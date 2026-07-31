package dto

import (
	"security-hub/internal/auth"
	"security-hub/internal/models"
)

// Nothing in this file carries a hash, a token hash, a TOTP secret or a recovery-code hash. The
// `make lint` check greps this package for those field names precisely so a future edit cannot
// quietly introduce one (CLAUDE.md 13.14).

// LoginRequest is POST /auth/login.
type LoginRequest struct {
	Username string `json:"username" validate:"required,max=64"`
	Password string `json:"password" validate:"required,max=256"`
	TOTPCode string `json:"totp_code" validate:"omitempty,len=6,numeric"`
}

// LoginResponse is returned on success, or with MFARequired set when a second factor is pending.
//
// CSRFToken is included so a client can issue its first state-changing request without an extra
// round trip to GET /auth/session (DECISIONS.md A14).
type LoginResponse struct {
	MFARequired        bool   `json:"mfa_required,omitempty"`
	UserID             string `json:"user_id,omitempty"`
	Username           string `json:"username,omitempty"`
	Role               string `json:"role,omitempty"`
	CSRFToken          string `json:"csrf_token,omitempty"`
	MustChangePassword bool   `json:"must_change_password,omitempty"`
}

// SessionResponse is GET /auth/session.
//
// Permissions are sent so the UI can hide controls the user cannot use. They are a rendering hint
// and never authority: the server re-resolves from the role on every request (CLAUDE.md 6.3).
type SessionResponse struct {
	UserID             string   `json:"user_id"`
	Username           string   `json:"username"`
	FullName           string   `json:"full_name"`
	Email              string   `json:"email"`
	Role               string   `json:"role"`
	Permissions        []string `json:"permissions"`
	CSRFToken          string   `json:"csrf_token"`
	MFAEnabled         bool     `json:"mfa_enabled"`
	MustChangePassword bool     `json:"must_change_password"`
	SessionID          string   `json:"session_id"`
	ExpiresAt          string   `json:"expires_at"`
}

func NewSessionResponse(user models.User, session models.Session, csrfToken string) SessionResponse {
	perms := auth.PermissionsFor(user.Role)
	names := make([]string, 0, len(perms))
	for _, p := range perms {
		names = append(names, string(p))
	}

	return SessionResponse{
		UserID: user.ID, Username: user.Username, FullName: user.FullName, Email: user.Email,
		Role: string(user.Role), Permissions: names, CSRFToken: csrfToken,
		MFAEnabled: user.TOTPEnabled, MustChangePassword: user.MustChangePassword,
		SessionID: session.ID, ExpiresAt: Timestamp(session.AbsoluteExpiresAt),
	}
}

// ChangePasswordRequest is POST /auth/password.
type ChangePasswordRequest struct {
	CurrentPassword string `json:"current_password" validate:"required,max=256"`
	NewPassword     string `json:"new_password" validate:"required,min=12,max=256"`
}

// MFASetupResponse is POST /auth/mfa/setup. The secret is displayed once, for enrolment.
type MFASetupResponse struct {
	Secret     string `json:"secret"`
	OTPAuthURI string `json:"otpauth_uri"`
}

// MFAConfirmRequest is POST /auth/mfa/confirm.
type MFAConfirmRequest struct {
	TOTPCode string `json:"totp_code" validate:"required,len=6,numeric"`
}

// RecoveryCodesResponse carries codes shown exactly once. They are hashed on the way into storage
// and cannot be re-displayed.
type RecoveryCodesResponse struct {
	RecoveryCodes []string `json:"recovery_codes"`
	Warning       string   `json:"warning"`
}

// MFADisableRequest is POST /auth/mfa/disable. Both factors are required: turning off a second
// factor is itself a privileged act.
type MFADisableRequest struct {
	Password string `json:"password" validate:"required,max=256"`
	TOTPCode string `json:"totp_code" validate:"required,len=6,numeric"`
}

// RecoveryRequest is POST /auth/recovery — the offline account-recovery path.
type RecoveryRequest struct {
	Username     string `json:"username" validate:"required,max=64"`
	RecoveryCode string `json:"recovery_code" validate:"required,max=128"`
	NewPassword  string `json:"new_password" validate:"required,min=12,max=256"`
}

// SetupStatusResponse is GET /setup/status.
type SetupStatusResponse struct {
	SetupRequired bool `json:"setup_required"`
}

// BootstrapRequest is POST /setup/bootstrap.
type BootstrapRequest struct {
	SetupToken string `json:"setup_token" validate:"required,max=128"`
	Username   string `json:"username" validate:"required,username"`
	Password   string `json:"password" validate:"required,min=12,max=256"`
	FullName   string `json:"full_name" validate:"omitempty,max=128"`
}

// User is the user representation. No credential field appears here at all.
type User struct {
	ID                 string  `json:"id"`
	Username           string  `json:"username"`
	Email              string  `json:"email"`
	FullName           string  `json:"full_name"`
	Role               string  `json:"role"`
	Status             string  `json:"status"`
	MFAEnabled         bool    `json:"mfa_enabled"`
	MustChangePassword bool    `json:"must_change_password"`
	LastLoginAt        *string `json:"last_login_at"`
	CreatedAt          string  `json:"created_at"`
	// IsLocked is derived rather than exposing LockedUntil, which would let a caller time a
	// lockout window precisely.
	IsLocked bool `json:"is_locked"`
}

func NewUser(u models.User) User {
	return User{
		ID: u.ID, Username: u.Username, Email: u.Email, FullName: u.FullName,
		Role: string(u.Role), Status: string(u.Status),
		MFAEnabled: u.TOTPEnabled, MustChangePassword: u.MustChangePassword,
		LastLoginAt: TimestampPtr(u.LastLoginAt), CreatedAt: Timestamp(u.CreatedAt),
		IsLocked: u.LockedUntil != nil,
	}
}

func NewUsers(users []models.User) []User {
	out := make([]User, 0, len(users))
	for _, u := range users {
		out = append(out, NewUser(u))
	}
	return out
}

// CreateUserRequest is POST /users.
type CreateUserRequest struct {
	Username string `json:"username" validate:"required,username"`
	Email    string `json:"email" validate:"omitempty,email,max=254"`
	FullName string `json:"full_name" validate:"omitempty,max=128"`
	Role     string `json:"role" validate:"required,oneof=owner admin operator viewer"`
	Password string `json:"password" validate:"required,min=12,max=256"`
}

// UpdateUserRequest is PATCH /users/:id.
type UpdateUserRequest struct {
	Email    *string `json:"email" validate:"omitempty,email,max=254"`
	FullName *string `json:"full_name" validate:"omitempty,max=128"`
	Role     *string `json:"role" validate:"omitempty,oneof=owner admin operator viewer"`
}

// ResetPasswordRequest is POST /users/:id/password-reset.
type ResetPasswordRequest struct {
	NewPassword string `json:"new_password" validate:"required,min=12,max=256"`
}

// Session is a session as its owner sees it. TokenHash and CSRFTokenHash are absent.
type Session struct {
	ID           string  `json:"id"`
	IPAddress    string  `json:"ip_address"`
	UserAgent    string  `json:"user_agent"`
	CreatedAt    string  `json:"created_at"`
	LastActiveAt string  `json:"last_active_at"`
	ExpiresAt    string  `json:"expires_at"`
	RevokedAt    *string `json:"revoked_at"`
	IsCurrent    bool    `json:"is_current"`
}

func NewSessions(sessions []models.Session, currentID string) []Session {
	out := make([]Session, 0, len(sessions))
	for _, s := range sessions {
		out = append(out, Session{
			ID: s.ID, IPAddress: s.IPAddress, UserAgent: s.UserAgent,
			CreatedAt: Timestamp(s.CreatedAt), LastActiveAt: Timestamp(s.LastActiveAt),
			ExpiresAt: Timestamp(s.AbsoluteExpiresAt), RevokedAt: TimestampPtr(s.RevokedAt),
			IsCurrent: s.ID == currentID,
		})
	}
	return out
}

// RoleMatrixResponse is GET /roles, so the UI can render permission-aware controls.
type RoleMatrixResponse struct {
	Roles map[string][]string `json:"roles"`
}

func NewRoleMatrix() RoleMatrixResponse {
	matrix := auth.RoleMatrix()
	out := make(map[string][]string, len(matrix))
	for role, perms := range matrix {
		names := make([]string, 0, len(perms))
		for _, p := range perms {
			names = append(names, string(p))
		}
		out[string(role)] = names
	}
	return RoleMatrixResponse{Roles: out}
}

// AuditEntry is one audit record. The hash chain fields are exposed deliberately: they are what
// make the log verifiable by a third party, and they reveal nothing on their own.
type AuditEntry struct {
	ID            uint    `json:"id"`
	Timestamp     string  `json:"timestamp"`
	ActorUserID   *string `json:"actor_user_id"`
	ActorUsername string  `json:"actor_username"`
	ActorRole     string  `json:"actor_role"`
	SessionID     *string `json:"session_id"`
	Action        string  `json:"action"`
	ResourceType  string  `json:"resource_type"`
	ResourceID    string  `json:"resource_id"`
	Result        string  `json:"result"`
	IPAddress     string  `json:"ip_address"`
	Details       string  `json:"details"`
	PrevHash      string  `json:"prev_hash"`
	Hash          string  `json:"hash"`
}

func NewAuditEntries(entries []models.AuditLog) []AuditEntry {
	out := make([]AuditEntry, 0, len(entries))
	for _, e := range entries {
		out = append(out, AuditEntry{
			ID: e.ID, Timestamp: Timestamp(e.Timestamp),
			ActorUserID: e.ActorUserID, ActorUsername: e.ActorUsername, ActorRole: e.ActorRole,
			SessionID: e.SessionID, Action: e.Action,
			ResourceType: e.ResourceType, ResourceID: e.ResourceID,
			Result: string(e.Result), IPAddress: e.IPAddress, Details: e.Details,
			PrevHash: e.PrevHash, Hash: e.Hash,
		})
	}
	return out
}

// ReauthRequest guards the whole-appliance operations (DECISIONS.md A24).
type ReauthRequest struct {
	Password string `json:"password" validate:"required,max=256"`
	TOTPCode string `json:"totp_code" validate:"omitempty,len=6,numeric"`
	// Confirm must be the literal resource name, so a misdirected click cannot wipe an appliance.
	Confirm string `json:"confirm" validate:"required"`
}
