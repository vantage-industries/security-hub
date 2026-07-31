package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	gormlogger "gorm.io/gorm/logger"

	"security-hub/internal/auth"
	"security-hub/internal/config"
	"security-hub/internal/database"
	"security-hub/internal/handlers"
	"security-hub/internal/middleware"
	"security-hub/internal/seed"
	"security-hub/internal/server"
	"security-hub/internal/service"
	"security-hub/internal/system/mock"
)

// version is stamped into GET /system/status.
// TODO(migrations): set from build metadata (-ldflags) once there is a release pipeline.
const version = "0.1.0-mockup"

// hostname is reported by GET /system/status. A failure is not fatal: the appliance still works
// without knowing its own name, and refusing to start over it would be absurd.
func hostname() string {
	name, err := os.Hostname()
	if err != nil {
		return "securityhub"
	}
	return name
}

func main() {
	setupLogger(slog.LevelInfo)

	if err := run(); err != nil {
		slog.Error("startup failed", "error", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	slog.Info("starting securityhub-api", "version", version, "environment", cfg.Environment)

	db, err := database.Open(cfg.Database.Path, gormLogger(cfg))
	if err != nil {
		return err
	}
	defer func() { _ = database.Close(db) }()

	if err := database.Migrate(db); err != nil {
		return err
	}

	// The system layer is entirely mocked in this phase. Swapping in a real implementation means
	// constructing different values here and touching nothing else — no handler, service or route
	// changes (CLAUDE.md 7).
	secrets := mock.NewSecretProvider(cfg.Secrets.DeviceKey)
	deps := service.Deps{
		DB:       db,
		Audit:    auth.NewAppender(),
		Hostapd:  mock.NewHostapdManager(),
		Firewall: mock.NewFirewallRenderer(db),
		DHCP:     mock.NewDHCPManager(),
		Ipset:    mock.NewIpsetManager(),
		OUI:      mock.NewOUIResolver(db),
		Suricata: mock.NewSuricataReader(),
		Control:  mock.NewSystemController(hostname()),
	}

	sessions := auth.NewSessionManager(secrets,
		cfg.Auth.SessionIdleMinutes, cfg.Auth.SessionAbsoluteHours)
	totp := auth.NewTOTPManager(secrets)

	classification := service.NewClassificationService(deps)
	authSvc := service.NewAuthService(deps, sessions, totp, cfg.Auth)
	setupSvc := service.NewSetupService(deps, cfg.Auth)

	handlerDeps := handlers.Deps{
		Config:         cfg,
		Auth:           authSvc,
		Setup:          setupSvc,
		User:           service.NewUserService(deps, cfg.Auth),
		Device:         service.NewDeviceService(deps),
		Classification: classification,
		Onboarding:     service.NewOnboardingService(deps, classification),
		Firewall:       service.NewFirewallService(deps),
		Alert:          service.NewAlertService(deps, classification),
		DNS:            service.NewDNSService(deps),
		Network:        service.NewNetworkService(deps),
		Audit:          service.NewAuditService(deps),
		System:         service.NewSystemService(deps, cfg.Database.Path, version),
	}

	// Reference data. Idempotent: it returns immediately once the VLAN table is populated
	// (CLAUDE.md 9). No user is ever created here — the first run must go through
	// /setup/bootstrap (CLAUDE.md 14).
	if err := seed.Run(context.Background(), db); err != nil {
		return err
	}
	if err := seed.MaterializeSeedRules(context.Background(), db); err != nil {
		return err
	}

	// First-run bootstrap. A token is minted only while the appliance is unclaimed, and any
	// previous one is invalidated first: a token printed to a console nobody read must not stay
	// valid across reboots (CLAUDE.md 6.2, DECISIONS.md A12).
	token, err := setupSvc.EnsureSetupToken(context.Background())
	if err != nil {
		return err
	}
	service.PrintSetupToken(token)

	srv, err := server.New(cfg, handlerDeps, middleware.NewSet(authSvc, setupSvc), slog.Default())
	if err != nil {
		return err
	}

	return serve(srv, cfg)
}

// serve runs the server until interrupted, then drains in-flight requests.
func serve(srv *server.Server, cfg *config.Config) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	serverErr := make(chan error, 1)
	go func() {
		if err := srv.Start(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serverErr <- err
		}
	}()

	select {
	case err := <-serverErr:
		return err
	case <-ctx.Done():
		slog.Info("shutting down; press Ctrl+C again to force")
		stop()
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(),
		time.Duration(cfg.Server.ShutdownTimeoutSeconds)*time.Second)
	defer cancel()

	if err := srv.Shutdown(shutdownCtx); err != nil {
		return err
	}
	slog.Info("graceful shutdown complete")
	return nil
}

// gormLogger keeps SQL out of the log outside development.
//
// Query logging is useful while developing and actively harmful on a deployed appliance:
// statements carry their parameter values, and a login query's parameters include a username
// (CLAUDE.md 13.14).
func gormLogger(cfg *config.Config) gormlogger.Interface {
	if cfg.IsDevelopment() {
		return gormlogger.Default.LogMode(gormlogger.Warn)
	}
	return gormlogger.Discard
}
