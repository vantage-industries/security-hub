package handlers

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/labstack/echo/v4"

	"security-hub/internal/apierr"
	"security-hub/internal/auth"
	"security-hub/internal/config"
	"security-hub/internal/dto"
	"security-hub/internal/middleware"
	"security-hub/internal/models"
	"security-hub/internal/service"
)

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
	Vulnerability  *service.VulnerabilityService
	CVEScanner     *service.CVEScanner
}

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

func translate(err error) error {
	if err == nil {
		return nil
	}
	if apiErr, ok := apierr.As(err); ok {
		return apiErr
	}

	switch {
	case errors.Is(err, service.ErrInvalidCredentials):
		return apierr.New(http.StatusUnauthorized, codeInvalidCredentials,
			"Invalid credentials.")
	case errors.Is(err, auth.ErrCannotManageRole),
		errors.Is(err, auth.ErrCannotEscalate),
		errors.Is(err, auth.ErrCannotChangeOwnRole),
		errors.Is(err, auth.ErrLastOwner),
		errors.Is(err, auth.ErrUnknownRole):
		return apierr.Forbidden(apierr.CodePermissionDenied,
			"You do not have permission to perform this action.")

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
	case errors.Is(err, service.ErrFindingNotFound):
		return apierr.NotFound("cve_finding_not_found", "Vulnerability finding not found.")
	case errors.Is(err, service.ErrGenerationNotFound):
		return apierr.NotFound("firewall_generation_not_found", "Firewall generation not found.")
	case errors.Is(err, service.ErrWiFiNotConfigured):
		return apierr.NotFound("wifi_not_configured", "WiFi settings have not been initialised.")
	case errors.Is(err, service.ErrGuestSecretUnreadable):
		return apierr.NotFound("guest_secret_unreadable",
			"The guest passphrase could not be read from hostapd's configuration: "+
				strings.TrimPrefix(err.Error(), service.ErrGuestSecretUnreadable.Error()+": ")+".")

	case errors.Is(err, service.ErrVLANNotDeployed):
		return apierr.Conflict(codeVLANNotDeployed,
			"That VLAN is reserved and not deployed; devices cannot be placed in it.")
	case errors.Is(err, service.ErrVLANNotAssignable):
		return apierr.Conflict("vlan_not_assignable",
			"The guest segment is a separate SSID on its own radio and carries no per-device PSK, "+
				"so a device cannot be moved into it. Guests join the guest network directly.")
	case errors.Is(err, service.ErrNoActiveLease):
		return apierr.Conflict(codeNoActiveLease, "The device has no active lease.")
	case errors.Is(err, service.ErrNotPendingOnboarding):
		return apierr.Conflict("not_pending_onboarding",
			"That device is not awaiting an onboarding decision.")
	case errors.Is(err, service.ErrNotInQuarantine):
		return apierr.Conflict("not_in_quarantine", "That device is not in quarantine.")
	case errors.Is(err, service.ErrAlreadyAcknowledged):
		return apierr.Conflict("already_acknowledged", "That alert is already acknowledged.")
	case errors.Is(err, service.ErrFindingAcknowledged):
		return apierr.Conflict("already_acknowledged", "That finding is already acknowledged.")
	case errors.Is(err, service.ErrDeviceNotIdentified):
		return apierr.Conflict("device_not_identifiable",
			"That device records neither a vendor nor a model, so there is nothing to search a "+
				"vulnerability catalogue with. Set them on the device first.")
	case errors.Is(err, service.ErrCatalogDisabled):
		return apierr.Conflict("cve_catalog_disabled",
			"No vulnerability catalogue is configured on this appliance (cve.enabled is false or "+
				"cve.source is \"none\").")
	case errors.Is(err, service.ErrCatalogUnreachable):
		return apierr.New(http.StatusBadGateway, "cve_catalog_unreachable",
			"The vulnerability catalogue could not be reached: "+
				strings.TrimPrefix(err.Error(), service.ErrCatalogUnreachable.Error()+": ")+".")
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
	case errors.Is(err, service.ErrNoReservation):
		return apierr.Conflict("no_reservation", "That device has no DHCP reservation to release.")
	case errors.Is(err, service.ErrMACInUse):
		return apierr.Conflict("mac_in_use",
			"Another device already holds that MAC address. Rotate that device's PSK instead of "+
				"enrolling it twice.")
	case errors.Is(err, service.ErrQuarantineClosed):
		return apierr.Conflict(codeVLANNotDeployed,
			"The quarantine segment is not deployed, so no device can be enrolled into it.")
	case errors.Is(err, service.ErrProfileRuleEdit):
		return apierr.Conflict("profile_rule_immutable",
			"Profile-derived rules are managed by their policy profile; edit the profile instead.")
	case errors.Is(err, service.ErrSelfDelete):
		return apierr.Conflict("self_delete", "You cannot delete your own account.")
	case errors.Is(err, service.ErrNoAddressesFree):
		return apierr.Conflict("address_pool_exhausted",
			"No addresses are available in that VLAN's pool.")

	case errors.Is(err, service.ErrInvalidRule):
		return apierr.BadRequest(codeInvalidRule, err.Error())
	case errors.Is(err, service.ErrInvalidUsername):
		return apierr.BadRequest("invalid_username", err.Error())
	case errors.Is(err, service.ErrInvalidWiFi):
		return apierr.BadRequest("invalid_wifi_settings", err.Error())
	case errors.Is(err, service.ErrRadioReadOnly):
		return apierr.BadRequest("wifi_radio_read_only",
			"Those settings come from hostapd's own configuration, which this appliance's image "+
				"owns and this API does not write: "+
				strings.TrimPrefix(err.Error(), service.ErrRadioReadOnly.Error()+": ")+
				". GET /wifi/settings reports the live values under \"radio\".")
	case errors.Is(err, service.ErrIPOutsideSubnet):
		return apierr.BadRequest("ip_outside_subnet", err.Error())
	case errors.Is(err, models.ErrInvalidMAC), errors.Is(err, service.ErrMACNotUnicast):
		return apierr.BadRequest("invalid_mac", "That is not a valid station MAC address.")
	case errors.Is(err, service.ErrPassphraseCommon):
		return apierr.BadRequest("weak_device_passphrase",
			"That passphrase is one of the most commonly used passwords. Choose another.")
	case errors.Is(err, service.ErrPassphraseLength),
		errors.Is(err, service.ErrPassphraseCharset),
		errors.Is(err, service.ErrPassphraseSurrounded),
		errors.Is(err, service.ErrPassphraseEntropy):
		return apierr.BadRequest("invalid_device_passphrase", err.Error())
	case errors.Is(err, service.ErrClassMismatch):
		return apierr.BadRequest("classification_mismatch", err.Error())
	case errors.Is(err, service.ErrInvalidSetupToken):
		return apierr.BadRequest("invalid_setup_token", "The setup token is not valid.")

	case errors.Is(err, auth.ErrWeakPassword):
		return apierr.BadRequest("weak_password", err.Error())

	default:
		return apierr.Internal(err)
	}
}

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

func uintParam(c echo.Context, name string) (uint, error) {
	raw := c.Param(name)
	v, err := strconv.ParseUint(raw, 10, 32)
	if err != nil {
		return 0, apierr.BadRequest(codeInvalidRequest, "Invalid identifier in the request path.")
	}
	return uint(v), nil
}

func actor(c echo.Context) auth.Actor { return middleware.ActorFrom(c) }

func principal(c echo.Context) (middleware.Principal, error) {
	p, ok := middleware.PrincipalFrom(c)
	if !ok {
		return middleware.Principal{}, apierr.New(http.StatusUnauthorized,
			apierr.CodeUnauthenticated, "Authentication is required.")
	}
	return p, nil
}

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

func apiBadRequest(code, message string) error { return apierr.BadRequest(code, message) }

func uintQuery(raw string) (uint, error) {
	v, err := strconv.ParseUint(raw, 10, 32)
	if err != nil {
		return 0, apierr.BadRequest(codeInvalidRequest, "Invalid numeric filter value.")
	}
	return uint(v), nil
}
