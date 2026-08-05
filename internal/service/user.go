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

var usernamePattern = regexp.MustCompile(`^[a-z0-9._-]{3,32}$`)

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

type CreateUserRequest struct {
	Username  string
	Email     string
	FullName  string
	Role      models.Role
	Password  string
	Actor     auth.Actor
	ActorRole models.Role
}

func (s *UserService) Create(ctx context.Context, req CreateUserRequest) (models.User, error) {
	var created models.User

	username := normaliseUsername(req.Username)
	if err := validateUsername(username); err != nil {
		return models.User{}, err
	}
	if !req.Role.Valid() {
		return models.User{}, fmt.Errorf("%w: unknown role %q", ErrInvalidUsername, req.Role)
	}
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
			PasswordChangedAt:  time.Now().UTC(),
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

type UpdateUserRequest struct {
	Email     *string
	FullName  *string
	Role      *models.Role
	Actor     auth.Actor
	ActorRole models.Role
}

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

func (s *UserService) Enable(ctx context.Context, id string, actor auth.Actor, actorRole models.Role) error {
	return database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		user, err := repository.GetUser(tx, id)
		if err != nil {
			return translateNotFound(err, ErrUserNotFound)
		}
		if err := auth.CanManage(actorRole, user.Role, user.Role); err != nil {
			return err
		}

		before := userFields(user)
		user.Status = models.UserActive
		user.FailedLoginCount = 0
		user.LockedUntil = nil
		if err := repository.UpdateUser(tx, &user); err != nil {
			return fmt.Errorf("enable user: %w", err)
		}

		return s.auditUser(txCtx, tx, actor, "user.enable", id, before, userFields(user))
	})
}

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

func (s *UserService) assertNotLastOwner(tx *gorm.DB, user models.User, newRole models.Role, newStatus models.UserStatus) error {
	count, err := repository.CountActiveOwners(tx)
	if err != nil {
		return fmt.Errorf("count owners: %w", err)
	}
	stillOwner := newRole == models.RoleOwner && newStatus == models.UserActive
	return auth.CheckLastOwner(user.Role, int(count), stillOwner)
}
func (s *UserService) ListSessions(ctx context.Context, userID string, limit, offset int) ([]models.Session, int64, error) {
	return repository.ListSessionsForUser(s.deps.DB.WithContext(ctx), userID, limit, offset)
}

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

func userFields(user models.User) map[string]any {
	return map[string]any{
		"username": user.Username, "email": user.Email, "full_name": user.FullName,
		"role": string(user.Role), "status": string(user.Status),
		"must_change_password": user.MustChangePassword,
		// The brute-force lockout is a separate axis from Status: enabling an account has to
		// clear it too, and the diff should show that it did.
		"is_locked": user.LockedUntil != nil,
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
