package service

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"security-hub/internal/auth"
	"security-hub/internal/config"
	"security-hub/internal/database"
	"security-hub/internal/models"
	"security-hub/internal/repository"
)

// UserService implements CLAUDE.md 6.1 and 6.3's user management, including the privilege-escalation
// guards that must be explicit checks rather than emergent properties of the permission matrix.
type UserService struct {
	deps Deps
	cfg  config.AuthConfig
}

func NewUserService(deps Deps, cfg config.AuthConfig) *UserService {
	return &UserService{deps: deps, cfg: cfg}
}

var (
	ErrUsernameTaken   = errors.New("username is already taken")
	ErrInvalidUsername = errors.New("invalid username")
	ErrSelfDelete      = errors.New("a user cannot delete their own account")
)

// usernamePattern is CLAUDE.md 6.1's rule: lowercase, 3-32 characters, [a-z0-9._-].
var usernamePattern = regexp.MustCompile(`^[a-z0-9._-]{3,32}$`)

// normaliseUsername lowercases and trims. Usernames are stored lowercase and compared
// case-insensitively (CLAUDE.md 6.1), so "Owner" and "owner" must never become two accounts.
func normaliseUsername(username string) string {
	return strings.ToLower(strings.TrimSpace(username))
}

func validateUsername(username string) error {
	if !usernamePattern.MatchString(username) {
		return fmt.Errorf("%w: must be 3-32 characters of a-z, 0-9, dot, underscore or hyphen",
			ErrInvalidUsername)
	}
	return nil
}

func (s *UserService) List(ctx context.Context, filter repository.UserFilter, limit, offset int) ([]models.User, int64, error) {
	return repository.ListUsers(s.deps.DB.WithContext(ctx), filter, limit, offset)
}

func (s *UserService) Get(ctx context.Context, id string) (models.User, error) {
	user, err := repository.GetUser(s.deps.DB.WithContext(ctx), id)
	if err != nil {
		return models.User{}, translateNotFound(err, ErrUserNotFound)
	}
	return user, nil
}

// CreateUserRequest describes a new account.
type CreateUserRequest struct {
	Username  string
	Email     string
	FullName  string
	Role      models.Role
	Password  string
	Actor     auth.Actor
	ActorRole models.Role
}

// Create adds a user.
//
// CanManage is consulted before anything is written. CLAUDE.md 6.3 is explicit that an admin may
// not create an owner or another admin, and that this must be an explicit check — relying on the
// permission bits alone would let user:write imply the ability to mint a peer.
func (s *UserService) Create(ctx context.Context, req CreateUserRequest) (models.User, error) {
	var created models.User

	username := normaliseUsername(req.Username)
	if err := validateUsername(username); err != nil {
		return models.User{}, err
	}
	if !req.Role.Valid() {
		return models.User{}, fmt.Errorf("%w: unknown role %q", ErrInvalidUsername, req.Role)
	}
	// A new account has no current role, so the target's current and new roles are the same: the
	// question is simply whether the actor may manage an account at that level. Passing an empty
	// role here would fail CanManage's validity check and make every creation a 403.
	if err := auth.CanManage(req.ActorRole, req.Role, req.Role); err != nil {
		return models.User{}, err
	}
	if err := auth.ValidatePassword(req.Password, s.cfg.PasswordMinLength, s.cfg.PasswordMaxLength); err != nil {
		return models.User{}, err
	}

	err := database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		if _, err := repository.GetUserByUsername(tx, username); err == nil {
			return ErrUsernameTaken
		} else if !errors.Is(err, repository.ErrNotFound) {
			return fmt.Errorf("check username: %w", err)
		}

		hash, err := auth.HashPassword(req.Password)
		if err != nil {
			return fmt.Errorf("hash password: %w", err)
		}

		user := models.User{
			Username: username, Email: req.Email, FullName: req.FullName,
			Role: req.Role, Status: models.UserActive,
			PasswordHash: hash, PasswordAlgo: auth.PasswordAlgoArgon2id,
			PasswordChangedAt: time.Now().UTC(),
			// A password chosen by someone else is a shared secret until the owner replaces it.
			MustChangePassword: true,
			CreatedBy:          req.Actor.UserID,
		}
		if err := repository.CreateUser(tx, &user); err != nil {
			return fmt.Errorf("create user: %w", err)
		}
		created = user

		return s.auditUser(txCtx, tx, req.Actor, "user.create", user.ID, nil, userFields(user))
	})
	return created, err
}

// UpdateUserRequest carries the mutable profile fields plus an optional role change.
type UpdateUserRequest struct {
	Email     *string
	FullName  *string
	Role      *models.Role
	Actor     auth.Actor
	ActorRole models.Role
}

// Update edits a user, enforcing the role-change guards.
//
// A role change also revokes the target's sessions: their permission set just changed, and a live
// session carrying the old authority is exactly what CLAUDE.md 6.2's rotation-on-privilege-change
// rule exists to prevent.
func (s *UserService) Update(ctx context.Context, id string, req UpdateUserRequest) (models.User, error) {
	var updated models.User

	err := database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		user, err := repository.GetUser(tx, id)
		if err != nil {
			return translateNotFound(err, ErrUserNotFound)
		}
		before := userFields(user)

		roleChanged := false
		if req.Role != nil && *req.Role != user.Role {
			if !req.Role.Valid() {
				return fmt.Errorf("%w: unknown role %q", ErrInvalidUsername, *req.Role)
			}
			if err := auth.CheckSelfRoleChange(derefOrEmpty(req.Actor.UserID), id, user.Role, *req.Role); err != nil {
				return err
			}
			if err := auth.CanManage(req.ActorRole, user.Role, *req.Role); err != nil {
				return err
			}
			if err := s.assertNotLastOwner(tx, user, *req.Role, user.Status); err != nil {
				return err
			}
			user.Role = *req.Role
			roleChanged = true
		}
		if req.Email != nil {
			user.Email = *req.Email
		}
		if req.FullName != nil {
			user.FullName = *req.FullName
		}

		if err := repository.UpdateUser(tx, &user); err != nil {
			return fmt.Errorf("update user: %w", err)
		}
		updated = user

		action := "user.update"
		if roleChanged {
			action = "user.role_change"
			if err := repository.RevokeAllForUser(tx, id, "", models.RevokedRoleChange); err != nil {
				return fmt.Errorf("revoke sessions after role change: %w", err)
			}
		}
		return s.auditUser(txCtx, tx, req.Actor, action, id, before, userFields(user))
	})
	return updated, err
}

// Disable deactivates an account and revokes its sessions.
func (s *UserService) Disable(ctx context.Context, id string, actor auth.Actor, actorRole models.Role) error {
	return database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		user, err := repository.GetUser(tx, id)
		if err != nil {
			return translateNotFound(err, ErrUserNotFound)
		}
		if err := auth.CanManage(actorRole, user.Role, user.Role); err != nil {
			return err
		}
		if err := s.assertNotLastOwner(tx, user, user.Role, models.UserDisabled); err != nil {
			return err
		}

		before := userFields(user)
		user.Status = models.UserDisabled
		if err := repository.UpdateUser(tx, &user); err != nil {
			return fmt.Errorf("disable user: %w", err)
		}
		if err := repository.RevokeAllForUser(tx, id, "", models.RevokedAdminRevoke); err != nil {
			return fmt.Errorf("revoke sessions: %w", err)
		}

		return s.auditUser(txCtx, tx, actor, "user.disable", id, before, userFields(user))
	})
}

// Delete soft-deletes a user.
//
// The username is rewritten on the way out. Its unique index survives a soft delete, so a
// tombstone would permanently reserve the name — and an administrator who deletes "alice" would
// find they can never create an "alice" again. The audit log keeps the original in its
// denormalised ActorUsername (DECISIONS.md A9).
func (s *UserService) Delete(ctx context.Context, id string, actor auth.Actor, actorRole models.Role) error {
	return database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		if derefOrEmpty(actor.UserID) == id {
			return ErrSelfDelete
		}

		user, err := repository.GetUser(tx, id)
		if err != nil {
			return translateNotFound(err, ErrUserNotFound)
		}
		if err := auth.CanManage(actorRole, user.Role, user.Role); err != nil {
			return err
		}
		if err := s.assertNotLastOwner(tx, user, user.Role, models.UserDisabled); err != nil {
			return err
		}

		before := userFields(user)
		user.Username = fmt.Sprintf("%s#deleted#%s", user.Username, uuid.NewString())
		if err := repository.UpdateUser(tx, &user); err != nil {
			return fmt.Errorf("release username: %w", err)
		}
		if err := repository.RevokeAllForUser(tx, id, "", models.RevokedAdminRevoke); err != nil {
			return fmt.Errorf("revoke sessions: %w", err)
		}
		if err := repository.SoftDeleteUser(tx, id); err != nil {
			return translateNotFound(err, ErrUserNotFound)
		}

		return s.auditUser(txCtx, tx, actor, "user.delete", id, before, nil)
	})
}

// ResetPassword sets a new password on someone else's account and forces a change at next login.
func (s *UserService) ResetPassword(ctx context.Context, id, newPassword string, actor auth.Actor, actorRole models.Role) error {
	if err := auth.ValidatePassword(newPassword, s.cfg.PasswordMinLength, s.cfg.PasswordMaxLength); err != nil {
		return err
	}

	return database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		user, err := repository.GetUser(tx, id)
		if err != nil {
			return translateNotFound(err, ErrUserNotFound)
		}
		if err := auth.CanManage(actorRole, user.Role, user.Role); err != nil {
			return err
		}

		hash, err := auth.HashPassword(newPassword)
		if err != nil {
			return fmt.Errorf("hash password: %w", err)
		}
		user.PasswordHash = hash
		user.PasswordAlgo = auth.PasswordAlgoArgon2id
		user.PasswordChangedAt = time.Now().UTC()
		user.MustChangePassword = true
		// A reset also clears a lockout — otherwise an administrator would restore the password
		// and the user still could not log in.
		user.FailedLoginCount = 0
		user.LockedUntil = nil
		if err := repository.UpdateUser(tx, &user); err != nil {
			return fmt.Errorf("reset password: %w", err)
		}
		if err := repository.RevokeAllForUser(tx, id, "", models.RevokedPasswordChange); err != nil {
			return fmt.Errorf("revoke sessions: %w", err)
		}

		_, err = s.deps.Audit.Append(txCtx, tx, auth.Entry{
			Action: "password.reset_by_admin", ResourceType: "user", ResourceID: id,
			Result: models.AuditSuccess,
		}.WithActor(actor))
		return err
	})
}

// assertNotLastOwner refuses any change that would leave the appliance with no active owner.
//
// Nothing in CLAUDE.md forbids this, but the appliance would become permanently unadministrable —
// which is the same failure mode 6.2 rejects when it insists lockouts must auto-expire
// (DECISIONS.md A27).
func (s *UserService) assertNotLastOwner(tx *gorm.DB, user models.User, newRole models.Role, newStatus models.UserStatus) error {
	count, err := repository.CountActiveOwners(tx)
	if err != nil {
		return fmt.Errorf("count owners: %w", err)
	}
	stillOwner := newRole == models.RoleOwner && newStatus == models.UserActive
	return auth.CheckLastOwner(user.Role, int(count), stillOwner)
}

// ListSessions backs GET /users/:id/sessions and GET /sessions.
func (s *UserService) ListSessions(ctx context.Context, userID string, limit, offset int) ([]models.Session, int64, error) {
	return repository.ListSessionsForUser(s.deps.DB.WithContext(ctx), userID, limit, offset)
}

// RevokeSession revokes one session.
//
// A session belonging to someone else, when the caller lacks session:revoke_any, reports
// ErrSessionNotFound rather than a permission error — a 403 would confirm the ID exists and make
// session identifiers enumerable (DECISIONS.md A25).
func (s *UserService) RevokeSession(ctx context.Context, sessionID string, actor auth.Actor, canRevokeAny bool) error {
	return database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		session, err := repository.GetSession(tx, sessionID)
		if err != nil {
			return translateNotFound(err, ErrSessionNotFound)
		}
		if session.UserID != derefOrEmpty(actor.UserID) && !canRevokeAny {
			return ErrSessionNotFound
		}

		if err := repository.RevokeSession(tx, sessionID, models.RevokedAdminRevoke); err != nil {
			return translateNotFound(err, ErrSessionNotFound)
		}
		_, err = s.deps.Audit.Append(txCtx, tx, auth.Entry{
			Action: "session.revoke", ResourceType: "session", ResourceID: sessionID,
			Result: models.AuditSuccess,
		}.WithActor(actor))
		return err
	})
}

// userFields is the allow-listed projection for the audit log. Credential fields are absent by
// construction, not by filtering (CLAUDE.md 13.14).
func userFields(user models.User) map[string]any {
	return map[string]any{
		"username": user.Username, "email": user.Email, "full_name": user.FullName,
		"role": string(user.Role), "status": string(user.Status),
		"must_change_password": user.MustChangePassword,
	}
}

func (s *UserService) auditUser(ctx context.Context, tx *gorm.DB, actor auth.Actor, action, id string, before, after map[string]any) error {
	details, err := auth.CanonicalJSON(map[string]any{
		"changes": auth.DiffMap("user", before, after),
	})
	if err != nil {
		return err
	}
	_, err = s.deps.Audit.Append(ctx, tx, auth.Entry{
		Action: action, ResourceType: "user", ResourceID: id,
		Result: models.AuditSuccess, Details: details,
	}.WithActor(actor))
	return err
}
