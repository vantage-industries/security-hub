package main

import (
	"context"
	"errors"
	"fmt"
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
	"security-hub/internal/models"
	"security-hub/internal/seed"
	"security-hub/internal/server"
	"security-hub/internal/service"
	"security-hub/internal/system"
	"security-hub/internal/system/backend"
)

// version is stamped into GET /system/status.
// TODO(migrations): set from build metadata (-ldflags) once there is a release pipeline.
const version = "0.9.0"

//	@title SecurityHub API
//	@version 0.8.0
//	@description Central security node for IoT networks: router, access point and IDS/IPS in one appliance.
//	@description Devices are identified by a per-device PSK rather than a MAC address, land in the
//	@description quarantine VLAN first, and are then classified into a target segment. The database is the
//	@description source of truth; the nftables ruleset is a rendered artifact.
//	@description
//	@description Every route except /healthz, /setup/*, /auth/login, /auth/recovery, /auth/password-policy and
//	@description /swagger/* requires a session. The permission each route requires is stated in its description.
//	@description
//	@description On a fresh appliance every route answers 503 setup_required until POST /setup/bootstrap has run
//	@description with the one-time token printed to the console.
//	@description
//	@description One route is not listed below: `GET /healthz`, an unauthenticated liveness probe returning
//	@description `{"status":"ok"}`. It sits outside this document's base path, and swag resolves every route against
//	@description that base path, so listing it would publish it at the wrong address.
//
//	@contact.name SecurityHub
//	@license.name Proprietary
//
//	@host localhost:8080
//	@BasePath /api/v1
//	@schemes http https
//
//	@securityDefinitions.apikey	CookieAuth
//	@in cookie
//	@name sh_session
//	@description Opaque session token. Set by POST /auth/login as an httpOnly cookie; only its SHA-256 is stored server-side.
//
//	@securityDefinitions.apikey	CSRFToken
//	@in header
//	@name X-CSRF-Token
//	@description Required on POST, PUT, PATCH and DELETE. Obtain it from POST /auth/login or GET /auth/session; it is bound to the session and rotates with it.
//
//	@tag.name setup
//	@tag.description First-run bootstrap. Reachable before the appliance has an owner.
//	@tag.name auth
//	@tag.description Sessions, passwords, multi-factor and offline recovery.
//	@tag.name users
//	@tag.description User administration. An admin may manage operators and viewers, never an owner or another admin.
//	@tag.name sessions
//	@tag.description Active sessions and their revocation.
//	@tag.name audit
//	@tag.description Append-only, hash-chained audit log.
//	@tag.name devices
//	@tag.description Devices, their classification, credentials and timed access.
//	@tag.name onboarding
//	@tag.description Devices awaiting an onboarding decision. A projection over devices in the quarantine VLAN.
//	@tag.name vlans
//	@tag.description Network segments.
//	@tag.name policies
//	@tag.description Policy profiles: the rule templates materialised into firewall rules.
//	@tag.name firewall
//	@tag.description Enforced rules, deviation from the preset, and the rendered ruleset.
//	@tag.name alerts
//	@tag.description Detection events.
//	@tag.name quarantine
//	@tag.description Devices in the quarantine VLAN, however they got there.
//	@tag.name cve
//	@tag.description Publicly known vulnerabilities matched to devices. The appliance's only outbound
//	@tag.description connection. A finding is a vendor-and-model keyword match against a public catalogue,
//	@tag.description with no firmware version in it, so it reports exposure rather than proving it — and
//	@tag.description nothing here ever moves a device between segments.
//	@tag.name dns
//	@tag.description Observed domains per device.
//	@tag.name wifi
//	@tag.description Radio configuration. One SSID carries every classified segment, because a device is moved
//	@tag.description between segments by changing the VLAN its PSK maps to. A separate guest-only SSID on its own
//	@tag.description radio is the single approved exception; it is never a reclassification target.
//	@tag.name system
//	@tag.description Appliance status, OUI lookup and whole-appliance operations.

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

func checkSecrets(secrets system.SecretProvider) error {
	for _, purpose := range []string{system.PurposeCSRFSigning, system.PurposeTOTPEncryption} {
		if _, err := secrets.DeviceKey(context.Background(), purpose); err != nil {
			return fmt.Errorf("secret provider is not usable for %q: %w", purpose, err)
		}
	}
	return nil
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

	if err := seed.Run(context.Background(), db); err != nil {
		return err
	}
	if err := seed.MaterializeSeedRules(context.Background(), db); err != nil {
		return err
	}
	if err := seed.BackfillVLANTopology(context.Background(), db); err != nil {
		return err
	}
	if err := seed.MigrateLegacyAddressing(context.Background(), db); err != nil {
		return err
	}
	if err := seed.MigrateOnboardingSSID(context.Background(), db); err != nil {
		return err
	}
	if err := service.RescoreLegacyFingerprints(context.Background(), db); err != nil {
		return err
	}

	managementIface, err := database.VLANInterface(db, cfg.Network.ManagementVLAN)
	if err != nil {
		slog.Warn("could not resolve the management VLAN's interface; "+
			"the rendered ruleset will admit management only over the out-of-band path",
			"vlan", cfg.Network.ManagementVLAN, "error", err)
	}

	sys, err := backend.New(cfg.System.Backend, backend.Options{
		DB:        db,
		DeviceKey: cfg.Secrets.DeviceKey,
		Hostname:  hostname(),
		Network:   cfg.Network,
		Paths:     cfg.System.Paths,
		DBPath:    cfg.Database.Path,
		Version:   version,

		HostapdInterface:      cfg.System.HostapdInterface,
		HostapdGuestInterface: cfg.System.HostapdGuestInterface,
		NftFamily:             cfg.System.NftFamily,
		NftTable:              cfg.System.NftTable,

		ManagementVLANInterface: managementIface,
		FirewallGenerationDir:   cfg.System.FirewallGenerationDir,
		FirewallConfirmWindow:   cfg.System.FirewallConfirmWindow(),
		RetireNftFamily:         cfg.System.RetireNftFamily,
		RetireNftTable:          cfg.System.RetireNftTable,
		CVE:                     cfg.CVE,
	})
	if err != nil {
		return err
	}

	slog.Info("system backend resolved",
		"backend", cfg.System.Backend,
		"hostapd_psk_file", cfg.System.Paths.HostapdPSKFile,
		"dnsmasq_reservations", cfg.System.Paths.DnsmasqReservations,
		"dnsmasq_blocklist", cfg.System.Paths.DnsmasqBlocklist,
		"dnsmasq_leases", cfg.System.Paths.DnsmasqLeases,
		"hostapd_control", cfg.System.Paths.HostapdControl,
		"config_file", cfg.SourceFile)

	if err := checkSecrets(sys.Secrets); err != nil {
		return err
	}

	if err := service.AdoptRadioSettings(context.Background(), db, sys.Hostapd); err != nil {
		slog.Warn("could not reconcile the recorded radio settings with hostapd's config",
			"error", err)
	}

	deps := service.Deps{
		DB:            db,
		Audit:         auth.NewAppender(),
		Hostapd:       sys.Hostapd,
		Firewall:      sys.Firewall,
		DHCP:          sys.DHCP,
		Windows:       sys.Windows,
		OUI:           sys.OUI,
		Suricata:      sys.Suricata,
		Resolver:      sys.Resolver,
		Discovery:     sys.Discovery,
		Control:       sys.Control,
		Preflight:     sys.Preflight,
		Vulnerability: sys.Vulnerability,
	}

	sessions := auth.NewSessionManager(sys.Secrets,
		cfg.Auth.SessionIdleMinutes, cfg.Auth.SessionAbsoluteHours)
	totp := auth.NewTOTPManager(sys.Secrets)

	rec := service.NewFirewallReconciler(deps, service.ReconcilerConfig{
		Wait:     cfg.System.ReconcileWait(),
		Interval: cfg.System.ReconcileInterval(),
	})
	obs := service.NewDeviceObserver(deps, service.ObserverConfig{
		Interval: cfg.System.ObserveInterval(),
	})

	classification := service.NewClassificationService(deps, rec)
	alerts := service.NewAlertService(deps, classification)
	ids := service.NewIDSObserver(deps, alerts, service.IDSConfig{
		Interval:           cfg.IDS.PollInterval(),
		Lookback:           cfg.IDS.Lookback(),
		MaxEvents:          cfg.IDS.MaxEventsPerPass,
		AutoQuarantine:     cfg.IDS.AutoQuarantine,
		QuarantineSeverity: models.Severity(cfg.IDS.QuarantineAtOr),
	})
	authSvc := service.NewAuthService(deps, sessions, totp, cfg.Auth)
	setupSvc := service.NewSetupService(deps, cfg.Auth)

	vulnerability := service.NewVulnerabilityService(deps, service.VulnerabilityConfig{
		Enabled:    cfg.CVE.Enabled && cfg.CVE.Source != config.CVESourceNone,
		MaxResults: cfg.CVE.MaxResultsPerDevice,
		MinCVSS:    cfg.CVE.MinCVSS,
	})
	sweepInterval := time.Duration(0)
	if cfg.CVE.SweepEnabled() {
		sweepInterval = cfg.CVE.RefreshInterval()
	}
	cveSweep := service.NewCVEScanner(deps, vulnerability, service.CVEScannerConfig{
		Interval: sweepInterval,
		Batch:    cfg.CVE.SweepBatch,
		Stale:    cfg.CVE.RefreshInterval(),
	})

	handlerDeps := handlers.Deps{
		Config:         cfg,
		Auth:           authSvc,
		Setup:          setupSvc,
		User:           service.NewUserService(deps, cfg.Auth),
		Device:         service.NewDeviceService(deps, rec),
		Classification: classification,
		Onboarding:     service.NewOnboardingService(deps, classification),
		Firewall:       service.NewFirewallService(deps, rec),
		Alert:          alerts,
		DNS:            service.NewDNSService(deps, rec),
		Network:        service.NewNetworkService(deps, rec),
		Audit:          service.NewAuditService(deps),
		Vulnerability:  vulnerability,
		CVEScanner:     cveSweep,
		System: service.NewSystemService(deps, cfg.Database.Path, version).
			WithObserver(obs).WithIDSObserver(ids).WithVulnerability(vulnerability, cveSweep),
	}

	token, err := setupSvc.EnsureSetupToken(context.Background())
	if err != nil {
		return err
	}
	service.PrintSetupToken(token)

	srv, err := server.New(cfg, handlerDeps, middleware.NewSet(authSvc, setupSvc), slog.Default())
	if err != nil {
		return err
	}

	return serve(srv, cfg, rec, obs, ids, cveSweep)
}

func serve(srv *server.Server, cfg *config.Config,
	rec *service.FirewallReconciler, obs *service.DeviceObserver, ids *service.IDSObserver,
	cve *service.CVEScanner,
) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := rec.Start(ctx); err != nil {
		return err
	}

	if err := obs.Start(ctx); err != nil {
		return err
	}

	if err := ids.Start(ctx); err != nil {
		return err
	}

	if err := cve.Start(ctx); err != nil {
		return err
	}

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
	if err := rec.Stop(shutdownCtx); err != nil {
		slog.Warn("reconciler did not stop cleanly", "error", err)
	}
	if err := obs.Stop(shutdownCtx); err != nil {
		slog.Warn("observer did not stop cleanly", "error", err)
	}
	if err := ids.Stop(shutdownCtx); err != nil {
		slog.Warn("ids observer did not stop cleanly", "error", err)
	}
	if err := cve.Stop(shutdownCtx); err != nil {
		slog.Warn("cve sweep did not stop cleanly", "error", err)
	}
	slog.Info("graceful shutdown complete")
	return nil
}

func gormLogger(cfg *config.Config) gormlogger.Interface {
	if cfg.IsDevelopment() {
		return gormlogger.Default.LogMode(gormlogger.Warn)
	}
	return gormlogger.Discard
}
