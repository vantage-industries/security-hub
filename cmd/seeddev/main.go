//go:build seeddev

// Command seeddev creates the three non-owner demo accounts the frontend needs to exercise the
// permission matrix.
//
// It is behind a build tag so it cannot end up in a production binary, and it refuses to run in two
// further situations, each for its own reason:
//
// - when the environment is not development, because demo accounts with a published password are
// exactly the shipped-default-credential problem this product exists to argue against;
// - when the users table is empty, because the owner must come from POST /setup/bootstrap and
// nowhere else. Seeding an owner here would be the hardcoded fallback account that is
// forbidden, and it would make the fresh-database acceptance criterion unreproducible.
//
// So it creates admin, operator and viewer only, all of which must change their password at first
// sign-in.
//
// Run with: go run -tags seeddev./cmd/seeddev (or `make seed-dev`)
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"

	gormlogger "gorm.io/gorm/logger"

	"security-hub/internal/auth"
	"security-hub/internal/config"
	"security-hub/internal/database"
	"security-hub/internal/models"
	"security-hub/internal/repository"
	"security-hub/internal/service"
	"security-hub/internal/system/mock"
)

const devPassword = "ChangeMe_Dev_2026!"

var demoAccounts = []struct {
	Username string
	FullName string
	Role     models.Role
}{
	{Username: "admin", FullName: "Demo Admin", Role: models.RoleAdmin},
	{Username: "operator", FullName: "Demo Operator", Role: models.RoleOperator},
	{Username: "viewer", FullName: "Demo Viewer", Role: models.RoleViewer},
}

func main() {
	if err := run(); err != nil {
		slog.Error("seed-dev failed", "error", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}

	if !cfg.IsDevelopment() {
		return fmt.Errorf("refusing to run: environment is %q, not %q",
			cfg.Environment, config.EnvDevelopment)
	}

	db, err := database.Open(cfg.Database.Path, gormlogger.Discard)
	if err != nil {
		return err
	}
	defer func() { _ = database.Close(db) }()

	if err := database.Migrate(db); err != nil {
		return err
	}

	count, err := repository.CountUsers(db)
	if err != nil {
		return fmt.Errorf("count users: %w", err)
	}
	if count == 0 {
		return errors.New("refusing to run: no users exist yet. " +
			"Complete POST /api/v1/setup/bootstrap first — the owner account is only ever created there")
	}

	users := service.NewUserService(service.Deps{
		DB:      db,
		Audit:   auth.NewAppender(),
		Hostapd: mock.NewHostapdManager(),
		Firewall: mock.NewFirewallRenderer(db, mock.FirewallOptions{
			WANInterface:    cfg.Network.WANInterface,
			DNSInterception: cfg.Network.DNSInterception,
		}),
		DHCP:      mock.NewDHCPManager(),
		Windows:   mock.NewInternetWindowManager(),
		OUI:       mock.NewOUIResolver(db),
		Suricata:  mock.NewSuricataReader(),
		Control:   mock.NewSystemController("seeddev"),
		Preflight: mock.NewPreflightReporter(),
	}, cfg.Auth)

	ctx := context.Background()
	created, skipped := 0, 0

	for _, account := range demoAccounts {
		_, err := users.Create(ctx, service.CreateUserRequest{
			Username:  account.Username,
			FullName:  account.FullName,
			Role:      account.Role,
			Password:  devPassword,
			Actor:     seedActor(),
			ActorRole: models.RoleOwner,
		})
		switch {
		case errors.Is(err, service.ErrUsernameTaken):
			slog.Info("account already exists, skipping", "username", account.Username)
			skipped++
		case err != nil:
			return fmt.Errorf("create %s: %w", account.Username, err)
		default:
			slog.Info("created demo account",
				"username", account.Username, "role", string(account.Role))
			created++
		}
	}

	slog.Info("seed-dev complete", "created", created, "skipped", skipped)
	if created > 0 {
		slog.Info("all demo accounts share one password and must change it at first sign-in",
			"password", devPassword)
	}
	return nil
}

func seedActor() auth.Actor {
	return auth.Actor{
		Username: "seed-dev",
		Role:     string(models.RoleOwner),
	}
}
