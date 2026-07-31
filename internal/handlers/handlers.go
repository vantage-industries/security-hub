// Package handlers holds the Echo handlers.
//
// Handlers are deliberately thin: bind, call one service method, convert to a DTO. Domain logic
// lives in internal/service, so the same operation behaves identically however it is reached — the
// reclassification flow is the clearest case, with four callers and one implementation
// (CLAUDE.md 8).
//
// A handler never returns a GORM model (CLAUDE.md 10, DECISIONS.md C4) and never carries a
// TODO(system) marker (CLAUDE.md 13.13).
package handlers

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/labstack/echo/v4"

	"security-hub/internal/apierr"
	"security-hub/internal/auth"
	"security-hub/internal/config"
	"security-hub/internal/dto"
	"security-hub/internal/middleware"
	"security-hub/internal/service"
)

// Deps is everything the handlers need. One struct, assembled once in cmd/api, so adding a domain
// does not ripple through every constructor signature.
type Deps struct {
	Config         *config.Config
	Auth           *service.AuthService
	Setup          *service.SetupService
	User           *service.UserService
	Device         *service.DeviceService
	Classification *service.ClassificationService
	Onboarding     *service.OnboardingService
	Firewall       *service.FirewallService
	Alert          *service.AlertService
	DNS            *service.DNSService
	Network        *service.NetworkService
	Audit          *service.AuditService
	System         *service.SystemService
}

// Error codes returned by more than one handler. Domain-specific codes are declared beside the
// handler that returns them (DECISIONS.md C6).
const (
	codeDeviceNotFound     = "device_not_found"
	codeVLANNotFound       = "vlan_not_found"
	codeVLANNotDeployed    = "vlan_not_deployed"
	codeRuleNotFound       = "firewall_rule_not_found"
	codeUserNotFound       = "user_not_found"
	codeSessionNotFound    = "session_not_found"
	codeAlertNotFound      = "alert_not_found"
	codeDomainNotFound     = "dns_domain_not_found"
	codeProfileNotFound    = "policy_profile_not_found"
	codeInvalidRule        = "invalid_firewall_rule"
	codeNoActiveLease      = "no_active_lease"
	codeInvalidRequest     = "invalid_request"
	codeConflict           = "conflict"
	codeInvalidCredentials = "invalid_credentials"
)

// translate maps a domain error onto the CLAUDE.md 10 envelope.
//
// It is the single place service errors become HTTP, so a status cannot drift between two handlers
// that return the same error. Anything unrecognised becomes an opaque 500 — a service error whose
// text was written for an operator must not be echoed to a client.
func translate(err error) error {
	if err == nil {
		return nil
	}
	if apiErr, ok := apierr.As(err); ok {
		return apiErr
	}

	switch {
	// Authentication and authorization. Every credential failure collapses to one code and one
	// message, whatever actually went wrong (CLAUDE.md 6.1, 10).
	case errors.Is(err, service.ErrInvalidCredentials):
		return apierr.New(http.StatusUnauthorized, codeInvalidCredentials,
			"Invalid credentials.")
	// Every role-management refusal returns the same generic 403. The caller learns the action was
	// refused, not which internal rule refused it — telling an admin "you may not create another
	// admin" versus "you may not escalate" maps out the authority model for them.
	case errors.Is(err, auth.ErrCannotManageRole),
		errors.Is(err, auth.ErrCannotEscalate),
		errors.Is(err, auth.ErrCannotChangeOwnRole),
		errors.Is(err, auth.ErrLastOwner),
		errors.Is(err, auth.ErrUnknownRole):
		return apierr.Forbidden(apierr.CodePermissionDenied,
			"You do not have permission to perform this action.")

	// Not found.
	case errors.Is(err, service.ErrDeviceNotFound):
		return apierr.NotFound(codeDeviceNotFound, "Device not found.")
	case errors.Is(err, service.ErrVLANNotFound):
		return apierr.NotFound(codeVLANNotFound, "VLAN not found.")
	case errors.Is(err, service.ErrRuleNotFound):
		return apierr.NotFound(codeRuleNotFound, "Firewall rule not found.")
	case errors.Is(err, service.ErrUserNotFound):
		return apierr.NotFound(codeUserNotFound, "User not found.")
	case errors.Is(err, service.ErrSessionNotFound):
		return apierr.NotFound(codeSessionNotFound, "Session not found.")
	case errors.Is(err, service.ErrAlertNotFound):
		return apierr.NotFound(codeAlertNotFound, "Alert not found.")
	case errors.Is(err, service.ErrDomainNotFound):
		return apierr.NotFound(codeDomainNotFound, "DNS domain not found.")
	case errors.Is(err, service.ErrProfileNotFound):
		return apierr.NotFound(codeProfileNotFound, "Policy profile not found.")
	case errors.Is(err, service.ErrGenerationNotFound):
		return apierr.NotFound("firewall_generation_not_found", "Firewall generation not found.")
	case errors.Is(err, service.ErrWiFiNotConfigured):
		return apierr.NotFound("wifi_not_configured", "WiFi settings have not been initialised.")

	// Conflicts: the request is well-formed but the resource is in the wrong state.
	case errors.Is(err, service.ErrVLANNotDeployed):
		return apierr.Conflict(codeVLANNotDeployed,
			"That VLAN is reserved and not deployed; devices cannot be placed in it.")
	case errors.Is(err, service.ErrNoActiveLease):
		return apierr.Conflict(codeNoActiveLease, "The device has no active lease.")
	case errors.Is(err, service.ErrNotPendingOnboarding):
		return apierr.Conflict("not_pending_onboarding",
			"That device is not awaiting an onboarding decision.")
	case errors.Is(err, service.ErrNotInQuarantine):
		return apierr.Conflict("not_in_quarantine", "That device is not in quarantine.")
	case errors.Is(err, service.ErrAlreadyAcknowledged):
		return apierr.Conflict("already_acknowledged", "That alert is already acknowledged.")
	case errors.Is(err, service.ErrUsernameTaken):
		return apierr.Conflict("username_taken", "That username is already taken.")
	case errors.Is(err, service.ErrSetupAlreadyCompleted):
		return apierr.Conflict("setup_already_completed",
			"The appliance has already been configured.")
	case errors.Is(err, service.ErrMFAAlreadyEnabled):
		return apierr.Conflict("mfa_already_enabled", "Multi-factor authentication is already enabled.")
	case errors.Is(err, service.ErrMFANotEnabled):
		return apierr.Conflict("mfa_not_enabled", "Multi-factor authentication is not enabled.")
	case errors.Is(err, service.ErrNoPSK):
		return apierr.Conflict("no_active_psk", "The device has no active PSK.")
	case errors.Is(err, service.ErrIPInUse):
		return apierr.Conflict("ip_in_use", "That address is already leased to another device.")
	case errors.Is(err, service.ErrProfileRuleEdit):
		return apierr.Conflict("profile_rule_immutable",
			"Profile-derived rules are managed by their policy profile; edit the profile instead.")
	case errors.Is(err, service.ErrSelfDelete):
		return apierr.Conflict("self_delete", "You cannot delete your own account.")
	case errors.Is(err, service.ErrNoAddressesFree):
		return apierr.Conflict("address_pool_exhausted",
			"No addresses are available in that VLAN's pool.")

	// Bad requests.
	case errors.Is(err, service.ErrInvalidRule):
		return apierr.BadRequest(codeInvalidRule, err.Error())
	case errors.Is(err, service.ErrInvalidUsername):
		return apierr.BadRequest("invalid_username", err.Error())
	case errors.Is(err, service.ErrInvalidWiFi):
		return apierr.BadRequest("invalid_wifi_settings", err.Error())
	case errors.Is(err, service.ErrIPOutsideSubnet):
		return apierr.BadRequest("ip_outside_subnet", err.Error())
	case errors.Is(err, service.ErrClassMismatch):
		return apierr.BadRequest("classification_mismatch", err.Error())
	case errors.Is(err, service.ErrInvalidSetupToken):
		return apierr.BadRequest("invalid_setup_token", "The setup token is not valid.")

	// The password policy message is safe to display: it describes the rule, never the value.
	case errors.Is(err, auth.ErrWeakPassword):
		return apierr.BadRequest("weak_password", err.Error())

	default:
		return apierr.Internal(err)
	}
}

// page reads the list envelope's pagination parameters.
func page(c echo.Context) dto.Page {
	p := dto.Page{
		Limit:  intQuery(c, "limit", 0),
		Offset: intQuery(c, "offset", 0),
	}
	p.Normalize()
	return p
}

func intQuery(c echo.Context, name string, fallback int) int {
	raw := c.QueryParam(name)
	if raw == "" {
		return fallback
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return fallback
	}
	return v
}

// uintParam reads a numeric path parameter.
func uintParam(c echo.Context, name string) (uint, error) {
	raw := c.Param(name)
	v, err := strconv.ParseUint(raw, 10, 32)
	if err != nil {
		return 0, apierr.BadRequest(codeInvalidRequest, "Invalid identifier in the request path.")
	}
	return uint(v), nil
}

// actor is the audit identity for the current request.
func actor(c echo.Context) auth.Actor { return middleware.ActorFrom(c) }

// principal is the authenticated identity. Handlers reached through Authenticated can rely on it
// being present; the false branch is a programming error rather than a client one.
func principal(c echo.Context) (middleware.Principal, error) {
	p, ok := middleware.PrincipalFrom(c)
	if !ok {
		return middleware.Principal{}, apierr.New(http.StatusUnauthorized,
			apierr.CodeUnauthenticated, "Authentication is required.")
	}
	return p, nil
}

// boolQuery parses an optional boolean filter. A malformed value is ignored rather than rejected:
// list filters are conveniences, and failing the whole request over one is unhelpful.
func boolQuery(c echo.Context, name string) *bool {
	raw := c.QueryParam(name)
	if raw == "" {
		return nil
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		return nil
	}
	return &v
}

// apiBadRequest is a shorthand for the common 400.
func apiBadRequest(code, message string) error { return apierr.BadRequest(code, message) }

// uintQuery parses a numeric query parameter, rejecting a malformed one rather than ignoring it:
// a filter the caller meant to apply must not silently widen the result set.
func uintQuery(raw string) (uint, error) {
	v, err := strconv.ParseUint(raw, 10, 32)
	if err != nil {
		return 0, apierr.BadRequest(codeInvalidRequest, "Invalid numeric filter value.")
	}
	return uint(v), nil
}
