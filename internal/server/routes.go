package server

import (
	"github.com/labstack/echo/v4"

	"security-hub/internal/auth"
	"security-hub/internal/config"
	"security-hub/internal/handlers"
	"security-hub/internal/middleware"
	"security-hub/internal/models"
)

// registerRoutes wires the whole API surface.
//
// Every route except /healthz, /setup/*, /auth/login, /auth/recovery, /auth/password-policy and
// /swagger/* carries Authenticated. There are no unauthenticated data routes (CLAUDE.md 6.3).
// CLAUDE.md 6.3's list omits recovery and password-policy, which are unauthenticated by definition
// — a user who cannot sign in cannot fetch the rules for the password they are about to set
// (DECISIONS.md A15).
//
// The required permission is attached at the route, not checked inside the handler, so the
// authority for an endpoint is visible in one place and an unprotected route is obvious by its
// absence.
func registerRoutes(e *echo.Echo, deps handlers.Deps, mw *middleware.Set, cfg *config.Config) {
	authH := handlers.NewAuthHandler(deps)
	deviceH := handlers.NewDeviceHandler(deps)
	networkH := handlers.NewNetworkHandler(deps)
	eventsH := handlers.NewEventsHandler(deps)

	// Unauthenticated liveness. Deliberately outside /api/v1 and free of any detail.
	e.GET("/healthz", eventsH.Healthz)

	api := e.Group("/api/v1")

	registerSetupRoutes(api, authH)
	registerAuthRoutes(api, authH, mw, cfg)

	// Everything below requires a session. NoStore marks the responses uncacheable, and CSRF
	// guards the state-changing methods.
	secured := api.Group("", mw.Authenticated(), middleware.NoStore(), mw.CSRF())

	registerDeviceRoutes(secured, deviceH, mw)
	registerOnboardingRoutes(secured, deviceH, mw)
	registerNetworkRoutes(secured, networkH, mw)
	registerFirewallRoutes(secured, networkH, mw)
	registerAlertRoutes(secured, eventsH, deviceH, mw)
	registerDNSRoutes(secured, eventsH, mw)
	registerWiFiRoutes(secured, networkH, mw)
	registerUserRoutes(secured, eventsH, authH, mw)
	registerSystemRoutes(secured, eventsH, mw)
}

// registerSetupRoutes: reachable before the appliance has an owner. SetupGate lets these through;
// once bootstrapped, Bootstrap itself returns 409 (DECISIONS.md A12).
func registerSetupRoutes(api *echo.Group, h *handlers.AuthHandler) {
	setup := api.Group("/setup")
	setup.GET("/status", h.SetupStatus)
	setup.POST("/bootstrap", h.Bootstrap)
}

func registerAuthRoutes(api *echo.Group, h *handlers.AuthHandler, mw *middleware.Set, cfg *config.Config) {
	group := api.Group("/auth")

	// The credential endpoints carry the per-IP rate limits. They are applied here rather than
	// globally so that an attacker grinding on /auth/login cannot also exhaust the limit for
	// legitimate traffic elsewhere (CLAUDE.md 6.2, DECISIONS.md A29).
	limits := middleware.LoginRateLimit(cfg.Auth.RateLimit)

	group.POST("/login", h.Login, limits...)
	group.POST("/recovery", h.Recover, limits...)
	group.GET("/password-policy", h.PasswordPolicy)

	// Authenticated auth routes.
	secured := group.Group("", mw.Authenticated(), middleware.NoStore(), mw.CSRF())
	secured.POST("/logout", h.Logout)
	secured.POST("/logout-all", h.LogoutAll)
	secured.GET("/session", h.Session)
	secured.POST("/password", h.ChangePassword)
	secured.POST("/mfa/setup", h.SetupMFA)
	secured.POST("/mfa/confirm", h.ConfirmMFA)
	secured.POST("/mfa/disable", h.DisableMFA)
	secured.POST("/mfa/recovery-codes", h.RegenerateRecoveryCodes)
}

func registerDeviceRoutes(g *echo.Group, h *handlers.DeviceHandler, mw *middleware.Set) {
	devices := g.Group("/devices")

	devices.GET("", h.List, mw.RequirePermission(auth.PermDeviceRead))
	devices.GET("/:id", h.Get, mw.RequirePermission(auth.PermDeviceRead))
	devices.PATCH("/:id", h.Update, mw.RequirePermission(auth.PermDeviceUpdate))
	devices.DELETE("/:id", h.Delete, mw.RequirePermission(auth.PermDeviceDelete))
	devices.POST("/:id/classify", h.Classify, mw.RequirePermission(auth.PermDeviceClassify))

	devices.GET("/:id/sessions", h.Sessions, mw.RequirePermission(auth.PermDeviceRead))
	devices.GET("/:id/leases", h.Leases, mw.RequirePermission(auth.PermDeviceRead))
	devices.GET("/:id/fingerprints", h.Fingerprints, mw.RequirePermission(auth.PermDeviceRead))

	// These two are device sub-resources but carry the permission of the data they return, not of
	// the device (CLAUDE.md 8).
	devices.GET("/:id/domains", h.Domains, mw.RequirePermission(auth.PermDNSRead))
	devices.GET("/:id/alerts", h.Alerts, mw.RequirePermission(auth.PermAlertRead))

	devices.POST("/:id/psk/rotate", h.RotatePSK, mw.RequirePermission(auth.PermDevicePSKRotate))
	devices.DELETE("/:id/psk", h.RevokePSK, mw.RequirePermission(auth.PermDevicePSKRevoke))
	devices.PUT("/:id/static-ip", h.SetStaticIP, mw.RequirePermission(auth.PermDeviceStaticIP))
	devices.DELETE("/:id/static-ip", h.ClearStaticIP, mw.RequirePermission(auth.PermDeviceStaticIP))
	devices.POST("/:id/internet-window", h.GrantInternetWindow,
		mw.RequirePermission(auth.PermInternetWindow))
	devices.DELETE("/:id/internet-window", h.RevokeInternetWindow,
		mw.RequirePermission(auth.PermInternetWindow))
}

func registerOnboardingRoutes(g *echo.Group, h *handlers.DeviceHandler, mw *middleware.Set) {
	onboarding := g.Group("/onboarding")
	onboarding.GET("/pending", h.ListPendingOnboarding, mw.RequirePermission(auth.PermOnboardingRead))
	onboarding.POST("/:id/approve", h.ApproveOnboarding, mw.RequirePermission(auth.PermOnboardingDecide))
	onboarding.POST("/:id/reject", h.RejectOnboarding, mw.RequirePermission(auth.PermOnboardingDecide))
}

func registerNetworkRoutes(g *echo.Group, h *handlers.NetworkHandler, mw *middleware.Set) {
	vlans := g.Group("/vlans")
	vlans.GET("", h.ListVLANs, mw.RequirePermission(auth.PermVLANRead))
	vlans.GET("/:vid", h.GetVLAN, mw.RequirePermission(auth.PermVLANRead))
	vlans.PATCH("/:vid", h.UpdateVLAN, mw.RequirePermission(auth.PermVLANUpdate))
	vlans.GET("/:vid/devices", h.ListVLANDevices, mw.RequirePermission(auth.PermDeviceRead))

	profiles := g.Group("/policy-profiles")
	profiles.GET("", h.ListPolicyProfiles, mw.RequirePermission(auth.PermPolicyRead))
	profiles.GET("/:id", h.GetPolicyProfile, mw.RequirePermission(auth.PermPolicyRead))
	profiles.GET("/:id/rules", h.ListPolicyRules, mw.RequirePermission(auth.PermPolicyRead))
}

func registerFirewallRoutes(g *echo.Group, h *handlers.NetworkHandler, mw *middleware.Set) {
	firewall := g.Group("/firewall")
	firewall.GET("/rules", h.ListFirewallRules, mw.RequirePermission(auth.PermFirewallRead))
	firewall.POST("/rules", h.CreateFirewallRule, mw.RequirePermission(auth.PermFirewallRuleWrite))
	firewall.PATCH("/rules/:id", h.UpdateFirewallRule, mw.RequirePermission(auth.PermFirewallRuleWrite))
	firewall.DELETE("/rules/:id", h.DeleteFirewallRule, mw.RequirePermission(auth.PermFirewallRuleWrite))
	firewall.GET("/deviations", h.Deviations, mw.RequirePermission(auth.PermFirewallRead))
	firewall.GET("/preview", h.Preview, mw.RequirePermission(auth.PermFirewallRead))
	firewall.POST("/apply", h.ApplyFirewall, mw.RequirePermission(auth.PermFirewallApply))
	// Rollback is not in CLAUDE.md 8 but Rollback() and firewall.rollback are (DECISIONS.md A13).
	firewall.POST("/rollback", h.RollbackFirewall, mw.RequirePermission(auth.PermFirewallApply))
}

func registerAlertRoutes(g *echo.Group, h *handlers.EventsHandler, d *handlers.DeviceHandler, mw *middleware.Set) {
	alerts := g.Group("/alerts")
	alerts.GET("", h.ListAlerts, mw.RequirePermission(auth.PermAlertRead))
	alerts.GET("/:id", h.GetAlert, mw.RequirePermission(auth.PermAlertRead))
	alerts.POST("/:id/acknowledge", h.AcknowledgeAlert, mw.RequirePermission(auth.PermAlertAck))
	alerts.POST("/:id/false-positive", h.MarkFalsePositive, mw.RequirePermission(auth.PermAlertFalsePos))

	quarantine := g.Group("/quarantine")
	quarantine.GET("", d.ListQuarantine, mw.RequirePermission(auth.PermQuarantineRead))
	quarantine.POST("/:device_id/release", d.ReleaseQuarantine,
		mw.RequirePermission(auth.PermQuarantineRelease))
}

func registerDNSRoutes(g *echo.Group, h *handlers.EventsHandler, mw *middleware.Set) {
	dns := g.Group("/dns")
	dns.GET("/domains", h.ListDNSDomains, mw.RequirePermission(auth.PermDNSRead))
	dns.POST("/domains/:id/trust", h.TrustDomain, mw.RequirePermission(auth.PermDNSTrust))
	dns.POST("/domains/:id/block", h.BlockDomain, mw.RequirePermission(auth.PermDNSBlock))
	dns.DELETE("/domains/:id/block", h.UnblockDomain, mw.RequirePermission(auth.PermDNSBlock))
}

func registerWiFiRoutes(g *echo.Group, h *handlers.NetworkHandler, mw *middleware.Set) {
	wifi := g.Group("/wifi")
	wifi.GET("/settings", h.GetWiFi, mw.RequirePermission(auth.PermWiFiRead))
	wifi.PATCH("/settings", h.UpdateWiFi, mw.RequirePermission(auth.PermWiFiUpdate))
}

func registerUserRoutes(g *echo.Group, h *handlers.EventsHandler, a *handlers.AuthHandler, mw *middleware.Set) {
	users := g.Group("/users")
	users.GET("", h.ListUsers, mw.RequirePermission(auth.PermUserRead))
	users.POST("", h.CreateUser, mw.RequirePermission(auth.PermUserWrite))
	users.GET("/:id", h.GetUser, mw.RequirePermission(auth.PermUserRead))
	users.PATCH("/:id", h.UpdateUser, mw.RequirePermission(auth.PermUserWrite))
	users.POST("/:id/password-reset", h.ResetUserPassword, mw.RequirePermission(auth.PermUserWrite))
	users.POST("/:id/disable", h.DisableUser, mw.RequirePermission(auth.PermUserWrite))
	users.DELETE("/:id", h.DeleteUser, mw.RequirePermission(auth.PermUserDelete))
	users.GET("/:id/sessions", h.ListUserSessions, mw.RequirePermission(auth.PermSessionReadAll))

	// Own sessions need no permission: a user may always see and revoke their own. Revoking
	// someone else's is checked in the service, which returns 404 rather than 403 so session IDs
	// stay unenumerable (DECISIONS.md A25).
	sessions := g.Group("/sessions")
	sessions.GET("", h.ListOwnSessions)
	sessions.DELETE("/:id", h.RevokeSession)

	roles := g.Group("/roles")
	roles.GET("", a.Roles)
	// Registered as 501 so the contract is explicit in OpenAPI rather than an undocumented 404
	// (DECISIONS.md A26).
	roles.POST("", a.CreateRole, mw.RequirePermission(auth.PermUserWrite))

	audit := g.Group("/audit")
	audit.GET("", h.ListAudit, mw.RequirePermission(auth.PermAuditRead))
	audit.GET("/verify", h.VerifyAudit, mw.RequirePermission(auth.PermAuditRead))
}

func registerSystemRoutes(g *echo.Group, h *handlers.EventsHandler, mw *middleware.Set) {
	system := g.Group("/system")
	system.GET("/status", h.SystemStatus, mw.RequirePermission(auth.PermSystemRead))

	// Whole-appliance operations are owner-only and re-authenticate in the handler. The permission
	// matrix has no finer-grained bit for them, and owner-only is the intended bar
	// (DECISIONS.md A24).
	system.POST("/factory-reset", h.FactoryReset, mw.RequireRole(models.RoleOwner))
	system.POST("/reboot", h.Reboot, mw.RequireRole(models.RoleOwner))

	g.GET("/oui/lookup", h.LookupOUI, mw.RequirePermission(auth.PermDeviceRead))
}
