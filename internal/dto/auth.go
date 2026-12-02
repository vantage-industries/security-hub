package dto

import (
	"security-hub/internal/auth"
	"security-hub/internal/models"
)

type LoginRequest struct {
	Username string `json:"username" validate:"required,max=64"`
	Password string `json:"password" validate:"required,max=256"`
	TOTPCode string `json:"totp_code" validate:"omitempty,len=6,numeric"`
}

type LoginResponse struct {
	MFARequired        bool   `json:"mfa_required,omitempty"`
	UserID             string `json:"user_id,omitempty"`
	Username           string `json:"username,omitempty"`
	Role               string `json:"role,omitempty"`
	CSRFToken          string `json:"csrf_token,omitempty"`
	MustChangePassword bool   `json:"must_change_password,omitempty"`
}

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

type ChangePasswordRequest struct {
	CurrentPassword string `json:"current_password" validate:"required,max=256"`
	NewPassword     string `json:"new_password" validate:"required,min=12,max=256"`
}

type MFASetupResponse struct {
	Secret     string `json:"secret"`
	OTPAuthURI string `json:"otpauth_uri"`
}

type MFAConfirmRequest struct {
	TOTPCode string `json:"totp_code" validate:"required,len=6,numeric"`
}

type RecoveryCodesResponse struct {
	RecoveryCodes []string `json:"recovery_codes"`
	Warning       string   `json:"warning"`
}

type MFADisableRequest struct {
	Password string `json:"password" validate:"required,max=256"`
	TOTPCode string `json:"totp_code" validate:"required,len=6,numeric"`
}
type RecoveryRequest struct {
	Username     string `json:"username" validate:"required,max=64"`
	RecoveryCode string `json:"recovery_code" validate:"required,max=128"`
	NewPassword  string `json:"new_password" validate:"required,min=12,max=256"`
}
type SetupStatusResponse struct {
	SetupRequired    bool   `json:"setup_required"`
	ConnectedDevices int64  `json:"connected_devices,omitempty"`
	IPAddress        string `json:"ip_address,omitempty"`
	TurnOn           bool   `json:"turn_on"`
}

type BootstrapRequest struct {
	SetupToken string `json:"setup_token" validate:"required,max=128"`
	Username   string `json:"username" validate:"required,username"`
	Password   string `json:"password" validate:"required,min=12,max=256"`
	FullName   string `json:"full_name" validate:"omitempty,max=128"`
}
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
	IsLocked           bool    `json:"is_locked"`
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

type CreateUserRequest struct {
	Username string `json:"username" validate:"required,username"`
	Email    string `json:"email" validate:"omitempty,email,max=254"`
	FullName string `json:"full_name" validate:"omitempty,max=128"`
	Role     string `json:"role" validate:"required,oneof=owner admin operator viewer"`
	Password string `json:"password" validate:"required,min=12,max=256"`
}
type UpdateUserRequest struct {
	Email    *string `json:"email" validate:"omitempty,email,max=254"`
	FullName *string `json:"full_name" validate:"omitempty,max=128"`
	Role     *string `json:"role" validate:"omitempty,oneof=owner admin operator viewer"`
}
type ResetPasswordRequest struct {
	NewPassword string `json:"new_password" validate:"required,min=12,max=256"`
}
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

type ReauthRequest struct {
	Password string `json:"password" validate:"required,max=256"`
	TOTPCode string `json:"totp_code" validate:"omitempty,len=6,numeric"`
	Confirm  string `json:"confirm" validate:"required"`
}
