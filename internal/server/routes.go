package server

import (
	"github.com/labstack/echo/v4"
	echoswagger "github.com/swaggo/echo-swagger"

	"security-hub/internal/auth"
	"security-hub/internal/config"
	"security-hub/internal/handlers"
	"security-hub/internal/middleware"
)

func registerRoutes(e *echo.Echo, deps handlers.Deps, mw *middleware.Set, cfg *config.Config) {
	authH := handlers.NewAuthHandler(deps)
	deviceH := handlers.NewDeviceHandler(deps)
	networkH := handlers.NewNetworkHandler(deps)
	eventsH := handlers.NewEventsHandler(deps)
	cveH := handlers.NewVulnerabilityHandler(deps)
	e.GET("/healthz", eventsH.Healthz)

	// TODO(hardening): reconsider for production images, where the contract has no reader left
	e.GET("/swagger/*", echoswagger.WrapHandler)

	api := e.Group("/api/v1")

	registerSetupRoutes(api, authH)
	registerAuthRoutes(api, authH, mw, cfg)
	secured := api.Group("", mw.Authenticated(), middleware.NoStore(), mw.CSRF())
	registerDeviceRoutes(secured, deviceH, mw)
	registerCVERoutes(secured, cveH, mw)
	registerOnboardingRoutes(secured, deviceH, mw)
	registerNetworkRoutes(secured, networkH, mw)
	registerFirewallRoutes(secured, networkH, mw)
	registerAlertRoutes(secured, eventsH, deviceH, mw)
	registerDNSRoutes(secured, eventsH, mw)
	registerWiFiRoutes(secured, networkH, mw)
	registerUserRoutes(secured, eventsH, authH, mw)
	registerSystemRoutes(secured, eventsH, mw)
}

func registerSetupRoutes(api *echo.Group, h *handlers.AuthHandler) {
	setup := api.Group("/setup")
	setup.GET("/status", h.SetupStatus)
	setup.POST("/bootstrap", h.Bootstrap)
}

func registerAuthRoutes(api *echo.Group, h *handlers.AuthHandler, mw *middleware.Set, cfg *config.Config) {
	group := api.Group("/auth")

	limits := middleware.LoginRateLimit(cfg.Auth.RateLimit)

	group.POST("/login", h.Login, limits...)
	group.POST("/recovery", h.Recover, limits...)
	group.GET("/password-policy", h.PasswordPolicy)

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
	devices.POST("/enroll", h.Enroll, mw.RequirePermission(auth.PermDeviceEnroll))
	devices.GET("/:id", h.Get, mw.RequirePermission(auth.PermDeviceRead))
	devices.PATCH("/:id", h.Update, mw.RequirePermission(auth.PermDeviceUpdate))
	devices.DELETE("/:id", h.Delete, mw.RequirePermission(auth.PermDeviceDelete))
	devices.POST("/:id/classify", h.Classify, mw.RequirePermission(auth.PermDeviceClassify))

	devices.GET("/:id/sessions", h.Sessions, mw.RequirePermission(auth.PermDeviceRead))
	devices.GET("/:id/leases", h.Leases, mw.RequirePermission(auth.PermDeviceRead))
	devices.GET("/:id/fingerprints", h.Fingerprints, mw.RequirePermission(auth.PermDeviceRead))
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

func registerCVERoutes(g *echo.Group, h *handlers.VulnerabilityHandler, mw *middleware.Set) {
	devices := g.Group("/devices")
	devices.GET("/:id/cves", h.ListDeviceFindings, mw.RequirePermission(auth.PermCVERead))
	devices.POST("/:id/cve-scan", h.ScanDevice, mw.RequirePermission(auth.PermCVEScan))

	cve := g.Group("/cve")
	cve.GET("/status", h.Status, mw.RequirePermission(auth.PermCVERead))
	cve.GET("/findings", h.ListFindings, mw.RequirePermission(auth.PermCVERead))
	cve.GET("/findings/:id", h.GetFinding, mw.RequirePermission(auth.PermCVERead))
	cve.POST("/findings/:id/acknowledge", h.AcknowledgeFinding,
		mw.RequirePermission(auth.PermCVEAck))
	cve.POST("/findings/:id/dismiss", h.DismissFinding, mw.RequirePermission(auth.PermCVEDismiss))
	cve.DELETE("/findings/:id/dismiss", h.RestoreFinding, mw.RequirePermission(auth.PermCVEDismiss))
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
	firewall.GET("/status", h.FirewallStatus, mw.RequirePermission(auth.PermFirewallRead))
	firewall.POST("/apply", h.ApplyFirewall, mw.RequirePermission(auth.PermFirewallApply))
	// Rollback has no route in the original surface, but Rollback() and firewall.rollback exist.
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
	wifi.GET("/guest/clients", h.ListGuestClients, mw.RequirePermission(auth.PermWiFiRead))
	wifi.GET("/guest/credential", h.GetGuestCredential,
		mw.RequirePermission(auth.PermWiFiGuestSecretRead))

	// Not needed now hostapd is read only
	// wifi.PATCH("/settings", h.UpdateWiFi, mw.RequirePermission(auth.PermWiFiUpdate))
}

func registerUserRoutes(g *echo.Group, h *handlers.EventsHandler, a *handlers.AuthHandler, mw *middleware.Set) {
	users := g.Group("/users")
	users.GET("", h.ListUsers, mw.RequirePermission(auth.PermUserRead))
	users.POST("", h.CreateUser, mw.RequirePermission(auth.PermUserWrite))
	users.GET("/:id", h.GetUser, mw.RequirePermission(auth.PermUserRead))
	users.PATCH("/:id", h.UpdateUser, mw.RequirePermission(auth.PermUserWrite))
	users.POST("/:id/password-reset", h.ResetUserPassword, mw.RequirePermission(auth.PermUserWrite))
	users.POST("/:id/disable", h.DisableUser, mw.RequirePermission(auth.PermUserWrite))
	users.POST("/:id/enable", h.EnableUser, mw.RequirePermission(auth.PermUserWrite))
	users.DELETE("/:id", h.DeleteUser, mw.RequirePermission(auth.PermUserDelete))
	users.GET("/:id/sessions", h.ListUserSessions, mw.RequirePermission(auth.PermSessionReadAll))

	sessions := g.Group("/sessions")
	sessions.GET("", h.ListOwnSessions)
	sessions.DELETE("/:id", h.RevokeSession)

	roles := g.Group("/roles")
	roles.GET("", a.Roles)
	roles.POST("", a.CreateRole, mw.RequirePermission(auth.PermUserWrite))

	audit := g.Group("/audit")
	audit.GET("", h.ListAudit, mw.RequirePermission(auth.PermAuditRead))
	audit.GET("/verify", h.VerifyAudit, mw.RequirePermission(auth.PermAuditRead))
}

func registerSystemRoutes(g *echo.Group, h *handlers.EventsHandler, mw *middleware.Set) {
	system := g.Group("/system")
	system.GET("/status", h.SystemStatus, mw.RequirePermission(auth.PermSystemRead))
	system.GET("/display", h.GetDisplay, mw.RequirePermission(auth.PermSystemRead))
	system.POST("/display", h.SetDisplay, mw.RequirePermission(auth.PermSystemReboot))
	system.POST("/factory-reset", h.FactoryReset, mw.RequirePermission(auth.PermSystemFactoryReset))
	system.POST("/reboot", h.Reboot, mw.RequirePermission(auth.PermSystemReboot))

	g.GET("/oui/lookup", h.LookupOUI, mw.RequirePermission(auth.PermDeviceRead))
}
