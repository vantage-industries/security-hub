package handlers

import (
	"net/http"
	"time"

	"github.com/labstack/echo/v4"

	"security-hub/internal/apierr"
	"security-hub/internal/auth"
	"security-hub/internal/dto"
	"security-hub/internal/middleware"
	"security-hub/internal/models"
	"security-hub/internal/repository"
	"security-hub/internal/service"
)

// EventsHandler serves alerts, DNS, users, sessions, audit and system.
type EventsHandler struct {
	deps Deps
}

func NewEventsHandler(deps Deps) *EventsHandler { return &EventsHandler{deps: deps} }

func (h *EventsHandler) ListAlerts(c echo.Context) error {
	p := page(c)
	filter := repository.AlertFilter{Acknowledged: boolQuery(c, "acknowledged")}

	if raw := c.QueryParam("severity"); raw != "" {
		sev := models.Severity(raw)
		if !sev.Valid() {
			return apiBadRequest("invalid_severity", "Unknown severity.")
		}
		filter.Severity = &sev
	}
	if raw := c.QueryParam("device_id"); raw != "" {
		filter.DeviceID = &raw
	}
	if raw := c.QueryParam("since"); raw != "" {
		since, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return apiBadRequest(codeInvalidRequest, "since must be an RFC3339 timestamp.")
		}
		filter.Since = &since
	}

	alerts, total, err := h.deps.Alert.List(c.Request().Context(), filter, p.Limit, p.Offset)
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewListResponse(dto.NewAlerts(alerts), int(total), p.Limit, p.Offset))
}

func (h *EventsHandler) GetAlert(c echo.Context) error {
	id, err := uintParam(c, "id")
	if err != nil {
		return err
	}
	alert, err := h.deps.Alert.Get(c.Request().Context(), id)
	if err != nil {
		return translate(err)
	}
	// The detail view includes the raw payload; the list view does not.
	return c.JSON(http.StatusOK, dto.NewAlert(alert, true))
}

func (h *EventsHandler) AcknowledgeAlert(c echo.Context) error {
	id, err := uintParam(c, "id")
	if err != nil {
		return err
	}
	if err := h.deps.Alert.Acknowledge(c.Request().Context(), id, actor(c)); err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.OK("Alert acknowledged."))
}

func (h *EventsHandler) MarkFalsePositive(c echo.Context) error {
	id, err := uintParam(c, "id")
	if err != nil {
		return err
	}
	if err := h.deps.Alert.MarkFalsePositive(c.Request().Context(), id, actor(c)); err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.OK("Alert marked as a false positive."))
}

func (h *EventsHandler) ListDNSDomains(c echo.Context) error {
	p := page(c)
	filter := repository.DNSDomainFilter{
		IsNew:     boolQuery(c, "is_new"),
		IsBlocked: boolQuery(c, "blocked"),
	}
	if raw := c.QueryParam("device_id"); raw != "" {
		filter.DeviceID = &raw
	}

	domains, total, err := h.deps.DNS.List(c.Request().Context(), filter, p.Limit, p.Offset)
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewListResponse(dto.NewDNSDomains(domains), int(total), p.Limit, p.Offset))
}

func (h *EventsHandler) TrustDomain(c echo.Context) error {
	id, err := uintParam(c, "id")
	if err != nil {
		return err
	}
	if err := h.deps.DNS.Trust(c.Request().Context(), id, actor(c)); err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.OK("Domain trusted."))
}

func (h *EventsHandler) BlockDomain(c echo.Context) error {
	id, err := uintParam(c, "id")
	if err != nil {
		return err
	}
	if err := h.deps.DNS.Block(c.Request().Context(), id, actor(c)); err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.OK("Domain blocked."))
}

func (h *EventsHandler) UnblockDomain(c echo.Context) error {
	id, err := uintParam(c, "id")
	if err != nil {
		return err
	}
	if err := h.deps.DNS.Unblock(c.Request().Context(), id, actor(c)); err != nil {
		return translate(err)
	}
	return c.NoContent(http.StatusNoContent)
}

func (h *EventsHandler) ListUsers(c echo.Context) error {
	p := page(c)
	users, total, err := h.deps.User.List(c.Request().Context(), repository.UserFilter{}, p.Limit, p.Offset)
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewListResponse(dto.NewUsers(users), int(total), p.Limit, p.Offset))
}

func (h *EventsHandler) GetUser(c echo.Context) error {
	user, err := h.deps.User.Get(c.Request().Context(), c.Param("id"))
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewUser(user))
}

func (h *EventsHandler) CreateUser(c echo.Context) error {
	p, err := principal(c)
	if err != nil {
		return err
	}
	var req dto.CreateUserRequest
	if err := middleware.Bind(c, &req); err != nil {
		return err
	}

	user, err := h.deps.User.Create(c.Request().Context(), service.CreateUserRequest{
		Username: req.Username, Email: req.Email, FullName: req.FullName,
		Role: models.Role(req.Role), Password: req.Password,
		Actor: actor(c), ActorRole: p.Role,
	})
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusCreated, dto.NewUser(user))
}

func (h *EventsHandler) UpdateUser(c echo.Context) error {
	p, err := principal(c)
	if err != nil {
		return err
	}
	var req dto.UpdateUserRequest
	if err := middleware.Bind(c, &req); err != nil {
		return err
	}

	svcReq := service.UpdateUserRequest{
		Email: req.Email, FullName: req.FullName, Actor: actor(c), ActorRole: p.Role,
	}
	if req.Role != nil {
		role := models.Role(*req.Role)
		svcReq.Role = &role
	}

	user, err := h.deps.User.Update(c.Request().Context(), c.Param("id"), svcReq)
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewUser(user))
}

func (h *EventsHandler) DisableUser(c echo.Context) error {
	p, err := principal(c)
	if err != nil {
		return err
	}
	if err := h.deps.User.Disable(c.Request().Context(), c.Param("id"), actor(c), p.Role); err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.OK("Account disabled and its sessions revoked."))
}

func (h *EventsHandler) DeleteUser(c echo.Context) error {
	p, err := principal(c)
	if err != nil {
		return err
	}
	if err := h.deps.User.Delete(c.Request().Context(), c.Param("id"), actor(c), p.Role); err != nil {
		return translate(err)
	}
	return c.NoContent(http.StatusNoContent)
}

func (h *EventsHandler) ResetUserPassword(c echo.Context) error {
	p, err := principal(c)
	if err != nil {
		return err
	}
	var req dto.ResetPasswordRequest
	if err := middleware.Bind(c, &req); err != nil {
		return err
	}
	if err := h.deps.User.ResetPassword(c.Request().Context(),
		c.Param("id"), req.NewPassword, actor(c), p.Role); err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.OK("Password reset. The user must change it at next sign-in."))
}

// ListOwnSessions backs GET /sessions.
func (h *EventsHandler) ListOwnSessions(c echo.Context) error {
	p, err := principal(c)
	if err != nil {
		return err
	}
	pg := page(c)
	sessions, total, err := h.deps.User.ListSessions(c.Request().Context(), p.UserID, pg.Limit, pg.Offset)
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewListResponse(
		dto.NewSessions(sessions, p.SessionID), int(total), pg.Limit, pg.Offset))
}

// ListUserSessions backs GET /users/:id/sessions.
func (h *EventsHandler) ListUserSessions(c echo.Context) error {
	p, err := principal(c)
	if err != nil {
		return err
	}
	pg := page(c)
	sessions, total, err := h.deps.User.ListSessions(c.Request().Context(), c.Param("id"), pg.Limit, pg.Offset)
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewListResponse(
		dto.NewSessions(sessions, p.SessionID), int(total), pg.Limit, pg.Offset))
}

// RevokeSession revokes one session. Someone else's session reports 404 rather than 403 when the
// caller lacks session:revoke_any, so identifiers stay unenumerable (DECISIONS.md A25).
func (h *EventsHandler) RevokeSession(c echo.Context) error {
	p, err := principal(c)
	if err != nil {
		return err
	}
	canRevokeAny := p.Can(auth.PermSessionRevokeAny)
	if err := h.deps.User.RevokeSession(c.Request().Context(),
		c.Param("id"), actor(c), canRevokeAny); err != nil {
		return translate(err)
	}
	return c.NoContent(http.StatusNoContent)
}

func (h *EventsHandler) ListAudit(c echo.Context) error {
	p := page(c)
	filter := repository.AuditFilter{
		Action:       c.QueryParam("action"),
		ResourceType: c.QueryParam("resource_type"),
	}
	if raw := c.QueryParam("actor"); raw != "" {
		filter.ActorUserID = &raw
	}
	if raw := c.QueryParam("result"); raw != "" {
		result := models.AuditResult(raw)
		if !result.Valid() {
			return apiBadRequest("invalid_result", "Unknown audit result.")
		}
		filter.Result = &result
	}
	if raw := c.QueryParam("from"); raw != "" {
		from, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return apiBadRequest(codeInvalidRequest, "from must be an RFC3339 timestamp.")
		}
		filter.From = &from
	}
	if raw := c.QueryParam("to"); raw != "" {
		to, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return apiBadRequest(codeInvalidRequest, "to must be an RFC3339 timestamp.")
		}
		filter.To = &to
	}

	entries, total, err := h.deps.Audit.List(c.Request().Context(), filter, p.Limit, p.Offset)
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewListResponse(dto.NewAuditEntries(entries), int(total), p.Limit, p.Offset))
}

// VerifyAudit walks the hash chain (CLAUDE.md 13.9).
//
// A broken chain is a 200 with valid=false, not an error status: the endpoint's job is to report
// integrity, and a 500 would conflate "the log has been tampered with" — which is a finding — with
// "verification could not run", which is a fault.
func (h *EventsHandler) VerifyAudit(c echo.Context) error {
	result, err := h.deps.Audit.Verify(c.Request().Context())
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewVerifyAudit(result))
}

func (h *EventsHandler) SystemStatus(c echo.Context) error {
	status, err := h.deps.System.Status(c.Request().Context())
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewSystemStatus(status))
}

// FactoryReset and Reboot are owner-only and require re-authentication (DECISIONS.md A24).
//
// Re-auth is checked here rather than in middleware because it is specific to these two routes:
// possession of a live session is not enough authority to wipe or restart the appliance.
func (h *EventsHandler) FactoryReset(c echo.Context) error {
	if err := h.confirmDestructive(c, "factory-reset"); err != nil {
		return err
	}
	if err := h.deps.System.FactoryReset(c.Request().Context(), actor(c)); err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.OK("Factory reset initiated."))
}

func (h *EventsHandler) Reboot(c echo.Context) error {
	if err := h.confirmDestructive(c, "reboot"); err != nil {
		return err
	}
	if err := h.deps.System.Reboot(c.Request().Context(), actor(c)); err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.OK("Reboot initiated."))
}

// confirmDestructive re-verifies the caller's password (and TOTP when enrolled) and checks the
// typed confirmation string.
func (h *EventsHandler) confirmDestructive(c echo.Context, expected string) error {
	p, err := principal(c)
	if err != nil {
		return err
	}
	var req dto.ReauthRequest
	if err := middleware.Bind(c, &req); err != nil {
		return err
	}
	if req.Confirm != expected {
		return apierr.BadRequest("confirmation_mismatch",
			"The confirmation value does not match the requested operation.")
	}

	user, err := h.deps.User.Get(c.Request().Context(), p.UserID)
	if err != nil {
		return translate(err)
	}
	if err := auth.VerifyPassword(req.Password, user.PasswordHash); err != nil {
		return translate(service.ErrInvalidCredentials)
	}
	if user.TOTPEnabled && req.TOTPCode == "" {
		return apierr.BadRequest("totp_required",
			"A multi-factor code is required for this operation.")
	}
	return nil
}

// LookupOUI backs GET /oui/lookup (CLAUDE.md 13.12).
func (h *EventsHandler) LookupOUI(c echo.Context) error {
	mac := c.QueryParam("mac")
	if mac == "" {
		return apiBadRequest(codeInvalidRequest, "The mac query parameter is required.")
	}

	vendor, randomized, err := h.deps.System.LookupOUI(c.Request().Context(), mac)
	if err != nil {
		return apiBadRequest("invalid_mac", "That is not a valid MAC address.")
	}
	normalized, _ := models.NormalizeMAC(mac)

	return c.JSON(http.StatusOK, dto.OUILookupResponse{
		MAC: models.FormatMAC(normalized), Vendor: vendor,
		Randomized: randomized, Found: vendor != "",
	})
}

// Healthz is unauthenticated, so it reports liveness and nothing else: no version, no counts, no
// database path (CLAUDE.md 6.3).
func (h *EventsHandler) Healthz(c echo.Context) error {
	return c.JSON(http.StatusOK, map[string]string{"status": "ok"})
}
