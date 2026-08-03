package service

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"gorm.io/gorm"

	"security-hub/internal/auth"
	"security-hub/internal/config"
	"security-hub/internal/database"
	"security-hub/internal/models"
	"security-hub/internal/repository"
)

type SetupService struct {
	deps Deps
	cfg  config.AuthConfig
}

func NewSetupService(deps Deps, cfg config.AuthConfig) *SetupService {
	return &SetupService{deps: deps, cfg: cfg}
}

var (
	ErrSetupAlreadyCompleted = errors.New("setup has already been completed")
	ErrInvalidSetupToken     = errors.New("invalid setup token")
)

const setupTokenBytes = 32

func (s *SetupService) IsSetupRequired(ctx context.Context) (bool, error) {
	count, err := repository.CountUsers(s.deps.DB.WithContext(ctx))
	if err != nil {
		return false, fmt.Errorf("count users: %w", err)
	}
	return count == 0, nil
}

func (s *SetupService) EnsureSetupToken(ctx context.Context) (string, error) {
	required, err := s.IsSetupRequired(ctx)
	if err != nil {
		return "", err
	}
	if !required {
		return "", nil
	}

	var token string
	err = database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		now := time.Now().UTC()
		if err := repository.InvalidateUnconsumedSetupTokens(tx, now); err != nil {
			return fmt.Errorf("invalidate previous setup tokens: %w", err)
		}

		token, err = auth.GenerateToken(setupTokenBytes)
		if err != nil {
			return err
		}
		record := models.SetupToken{
			TokenHash: auth.HashToken(token),
			CreatedAt: now,
		}
		if err := repository.CreateSetupToken(tx, &record); err != nil {
			return fmt.Errorf("store setup token: %w", err)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

func PrintSetupToken(token string) {
	if token == "" {
		return
	}
	banner := strings.Repeat("=", 72)
	fmt.Printf("\n%s\nSecurityHub is not yet configured.\n\n"+
		"Complete setup with this one-time token:\n\n    %s\n\n"+
		"    POST /api/v1/setup/bootstrap { setup_token, username, password, full_name }\n\n"+
		"This token is valid until used and is regenerated on every restart.\n%s\n\n",
		banner, token, banner)
}

type BootstrapRequest struct {
	SetupToken string
	Username   string
	Password   string
	FullName   string
	IPAddress  string
	UserAgent  string
}

func (s *SetupService) Bootstrap(ctx context.Context, req BootstrapRequest) (models.User, error) {
	var owner models.User

	username := normaliseUsername(req.Username)
	if err := validateUsername(username); err != nil {
		return models.User{}, err
	}
	if err := auth.ValidatePassword(req.Password, s.cfg.PasswordMinLength, s.cfg.PasswordMaxLength); err != nil {
		return models.User{}, err
	}

	err := database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		count, err := repository.CountUsers(tx)
		if err != nil {
			return fmt.Errorf("count users: %w", err)
		}
		if count > 0 {
			return ErrSetupAlreadyCompleted
		}

		record, err := repository.GetSetupTokenByHash(tx, auth.HashToken(req.SetupToken))
		if err != nil {
			return ErrInvalidSetupToken
		}
		if subtle.ConstantTimeCompare(
			[]byte(record.TokenHash), []byte(auth.HashToken(req.SetupToken)),
		) != 1 {
			return ErrInvalidSetupToken
		}
		now := time.Now().UTC()
		if !record.IsUsableAt(now) {
			return ErrInvalidSetupToken
		}

		hash, err := auth.HashPassword(req.Password)
		if err != nil {
			return fmt.Errorf("hash password: %w", err)
		}
		owner = models.User{
			Username: username, FullName: req.FullName,
			Role: models.RoleOwner, Status: models.UserActive,
			PasswordHash: hash, PasswordAlgo: auth.PasswordAlgoArgon2id,
			PasswordChangedAt:  now,
			MustChangePassword: false,
			CreatedBy:          nil,
		}
		if err := repository.CreateUser(tx, &owner); err != nil {
			return fmt.Errorf("create owner: %w", err)
		}

		if err := repository.ConsumeSetupToken(tx, record.ID, now); err != nil {
			return fmt.Errorf("consume setup token: %w", err)
		}
		_, err = s.deps.Audit.Append(txCtx, tx, auth.Entry{
			Action: "setup.bootstrap", ResourceType: "user", ResourceID: owner.ID,
			Result: models.AuditSuccess,
		}.WithActor(auth.Actor{
			UserID: &owner.ID, Username: owner.Username, Role: string(owner.Role),
			IPAddress: req.IPAddress, UserAgent: req.UserAgent,
		}))
		return err
	})
	if err != nil {
		return models.User{}, err
	}

	slog.Info("appliance bootstrapped", "owner_id", owner.ID, "username", owner.Username)
	return owner, nil
}
