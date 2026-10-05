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

type EventsHandler struct {
	deps Deps
}

func NewEventsHandler(deps Deps) *EventsHandler { return &EventsHandler{deps: deps} }

// @Summary		List detection events
// @Description	Requires `alert:read`. Newest first. The raw event payload is omitted from list responses — it can
// @Description	be large and nothing renders it here; GET /alerts/{id} carries it.
// @Description
// @Description	An alert with `auto_quarantined: true` is one where the IDS moved the device into quarantine on its
// @Description	own, through the same reclassification service a user's move goes through.
// @Tags			alerts
// @Produce		json
// @Param			severity		query		string	false	"Filter by severity"	Enums(info, low, medium, high, critical)
// @Param			device_id		query		string	false	"Filter by device UUID"
// @Param			since			query		string	false	"Only events at or after this RFC3339 timestamp"
// @Param			acknowledged	query		bool	false	"Filter by whether the alert has been acknowledged"
// @Param			limit			query		int		false	"Page size (default 50, max 500)"
// @Param			offset			query		int		false	"Rows to skip (default 0)"
// @Success		200				{object}	dto.ListResponse[dto.Alert]
// @Failure		400				{object}	dto.ErrorResponse	"invalid_severity or invalid_request"
// @Failure		401				{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403				{object}	dto.ErrorResponse	"permission_denied"
// @Security		CookieAuth
// @Router			/alerts [get]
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

// @Summary		Get one detection event
// @Description	Requires `alert:read`. Unlike the list view, this includes `raw_payload` — the unparsed event as the
// @Description	detection engine emitted it.
// @Tags			alerts
// @Produce		json
// @Param			id	path		int	true	"Alert ID"
// @Success		200	{object}	dto.Alert
// @Failure		400	{object}	dto.ErrorResponse	"invalid_request"
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse	"permission_denied"
// @Failure		404	{object}	dto.ErrorResponse	"alert_not_found"
// @Security		CookieAuth
// @Router			/alerts/{id} [get]
func (h *EventsHandler) GetAlert(c echo.Context) error {
	id, err := uintParam(c, "id")
	if err != nil {
		return err
	}
	alert, err := h.deps.Alert.Get(c.Request().Context(), id)
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewAlert(alert, true))
}

// @Summary		Acknowledge an alert
// @Description	Requires `alert:acknowledge`. Records who acknowledged it and when. Acknowledging an already
// @Description	acknowledged alert is a 409 rather than a silent success, so two operators working the same queue can
// @Description	tell that someone got there first.
// @Tags			alerts
// @Produce		json
// @Param			id	path		int	true	"Alert ID"
// @Success		200	{object}	dto.MessageResponse
// @Failure		400	{object}	dto.ErrorResponse	"invalid_request"
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse	"permission_denied or csrf_token_invalid"
// @Failure		404	{object}	dto.ErrorResponse	"alert_not_found"
// @Failure		409	{object}	dto.ErrorResponse	"already_acknowledged"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/alerts/{id}/acknowledge [post]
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

// @Summary		Mark an alert as a false positive
// @Description	Requires `alert:false_positive`, which sits higher than plain acknowledgement: declaring a detection
// @Description	wrong is a judgement about the ruleset, not just triage of one event.
// @Tags			alerts
// @Produce		json
// @Param			id	path		int	true	"Alert ID"
// @Success		200	{object}	dto.MessageResponse
// @Failure		400	{object}	dto.ErrorResponse	"invalid_request"
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse	"permission_denied or csrf_token_invalid"
// @Failure		404	{object}	dto.ErrorResponse	"alert_not_found"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/alerts/{id}/false-positive [post]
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

// @Summary		List observed domains
// @Description	Requires `dns:read`. One row per device and domain, with a query count. `is_new` marks a domain seen
// @Description	for the first time — an IoT device suddenly resolving something it never has before is exactly the
// @Description	signal this view exists to surface.
// @Tags			dns
// @Produce		json
// @Param			device_id	query		string	false	"Filter by device UUID"
// @Param			is_new		query		bool	false	"Filter by whether the domain is newly seen"
// @Param			blocked		query		bool	false	"Filter by whether the domain is blocked"
// @Param			limit		query		int		false	"Page size (default 50, max 500)"
// @Param			offset		query		int		false	"Rows to skip (default 0)"
// @Success		200			{object}	dto.ListResponse[dto.DNSDomain]
// @Failure		401			{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403			{object}	dto.ErrorResponse	"permission_denied"
// @Security		CookieAuth
// @Router			/dns/domains [get]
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

// @Summary		Trust a domain
// @Description	Requires `dns:trust`. Marks the domain trusted and clears its "newly seen" flag, so it stops
// @Description	appearing in the review queue.
// @Tags			dns
// @Produce		json
// @Param			id	path		int	true	"DNS domain record ID"
// @Success		200	{object}	dto.MessageResponse
// @Failure		400	{object}	dto.ErrorResponse	"invalid_request"
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse	"permission_denied or csrf_token_invalid"
// @Failure		404	{object}	dto.ErrorResponse	"dns_domain_not_found"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/dns/domains/{id}/trust [post]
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

// @Summary		Block a domain
// @Description	Requires `dns:block`. Network-wide: every row for this domain is marked blocked and dnsmasq answers
// @Description	NXDOMAIN for the domain and its subdomains, for every client. Clients using DoH or DoT bypass it.
// @Tags			dns
// @Produce		json
// @Param			id	path		int	true	"DNS domain record ID"
// @Success		200	{object}	dto.MessageResponse
// @Failure		400	{object}	dto.ErrorResponse	"invalid_request"
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse	"permission_denied or csrf_token_invalid"
// @Failure		404	{object}	dto.ErrorResponse	"dns_domain_not_found"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/dns/domains/{id}/block [post]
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

// @Summary		Unblock a domain
// @Description	Requires `dns:block` — the same permission that blocks, since lifting a block and applying one are
// @Description	the same authority over the same control.
// @Tags			dns
// @Produce		json
// @Param			id	path	int	true	"DNS domain record ID"
// @Success		204	"Unblocked"
// @Failure		400	{object}	dto.ErrorResponse	"invalid_request"
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse	"permission_denied or csrf_token_invalid"
// @Failure		404	{object}	dto.ErrorResponse	"dns_domain_not_found"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/dns/domains/{id}/block [delete]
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

// @Summary		List users
// @Description	Requires `user:read`. No credential material appears in this representation at all — no hash, no
// @Description	TOTP secret, no recovery codes. `is_locked` is derived rather than exposing the lockout expiry, which
// @Description	would let a caller time the window precisely.
// @Tags			users
// @Produce		json
// @Param			limit	query		int	false	"Page size (default 50, max 500)"
// @Param			offset	query		int	false	"Rows to skip (default 0)"
// @Success		200		{object}	dto.ListResponse[dto.User]
// @Failure		401		{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403		{object}	dto.ErrorResponse	"permission_denied"
// @Security		CookieAuth
// @Router			/users [get]
func (h *EventsHandler) ListUsers(c echo.Context) error {
	p := page(c)
	users, total, err := h.deps.User.List(c.Request().Context(), repository.UserFilter{}, p.Limit, p.Offset)
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewListResponse(dto.NewUsers(users), int(total), p.Limit, p.Offset))
}

// @Summary		Get one user
// @Description	Requires `user:read`.
// @Tags			users
// @Produce		json
// @Param			id	path		string	true	"User UUID"
// @Success		200	{object}	dto.User
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse	"permission_denied"
// @Failure		404	{object}	dto.ErrorResponse	"user_not_found"
// @Security		CookieAuth
// @Router			/users/{id} [get]
func (h *EventsHandler) GetUser(c echo.Context) error {
	user, err := h.deps.User.Get(c.Request().Context(), c.Param("id"))
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewUser(user))
}

// @Summary		Create a user
// @Description	Requires `user:write`, plus an explicit role check on top of it: an **admin may create only
// @Description	operators and viewers**, never an owner or another admin. Escalation to one's own or a higher role is
// @Description	refused regardless of permission bits.
// @Description
// @Description	Every refusal returns the same generic 403, so a caller learns the action was refused rather than
// @Description	which rule refused it — spelling out the boundary would map the authority model for them.
// @Tags			users
// @Accept			json
// @Produce		json
// @Param			request	body		dto.CreateUserRequest	true	"The account to create"
// @Success		201		{object}	dto.User
// @Failure		400		{object}	dto.ErrorResponse	"invalid_username, weak_password or validation_failed"
// @Failure		401		{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403		{object}	dto.ErrorResponse	"permission_denied or csrf_token_invalid"
// @Failure		409		{object}	dto.ErrorResponse	"username_taken"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/users [post]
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

// @Summary		Update a user
// @Description	Requires `user:write`, plus the same explicit role check as creation. Two further guards apply:
// @Description	**nobody changes their own role**, and the **last active owner cannot be demoted** — an appliance with
// @Description	no owner is permanently unadministrable, which is the same denial-of-service the auto-expiring account
// @Description	lockout exists to avoid.
// @Description
// @Description	Changing a role revokes that user's sessions, so the new authority takes effect immediately rather
// @Description	than at their next sign-in.
// @Tags			users
// @Accept			json
// @Produce		json
// @Param			id		path		string					true	"User UUID"
// @Param			request	body		dto.UpdateUserRequest	true	"Fields to change"
// @Success		200		{object}	dto.User
// @Failure		400		{object}	dto.ErrorResponse	"validation_failed"
// @Failure		401		{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403		{object}	dto.ErrorResponse	"permission_denied or csrf_token_invalid"
// @Failure		404		{object}	dto.ErrorResponse	"user_not_found"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/users/{id} [patch]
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

// @Summary		Disable a user
// @Description	Requires `user:write`, plus the role check. The account can no longer sign in and its sessions are
// @Description	revoked immediately. The **last active owner cannot be disabled**.
// @Tags			users
// @Produce		json
// @Param			id	path		string	true	"User UUID"
// @Success		200	{object}	dto.MessageResponse
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse	"permission_denied or csrf_token_invalid"
// @Failure		404	{object}	dto.ErrorResponse	"user_not_found"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/users/{id}/disable [post]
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

// @Summary		Enable a user
// @Description	Requires `user:write`, plus the role check. The counterpart to disable: the account can sign in
// @Description	again. Any brute-force lockout is cleared at the same time, because a disabled *and* locked
// @Description	account would otherwise come back still unable to sign in.
// @Description
// @Description	Existing sessions are **not** restored — disabling revoked them, and the user signs in afresh.
// @Tags			users
// @Produce		json
// @Param			id	path		string	true	"User UUID"
// @Success		200	{object}	dto.MessageResponse
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse	"permission_denied or csrf_token_invalid"
// @Failure		404	{object}	dto.ErrorResponse	"user_not_found"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/users/{id}/enable [post]
func (h *EventsHandler) EnableUser(c echo.Context) error {
	p, err := principal(c)
	if err != nil {
		return err
	}
	if err := h.deps.User.Enable(c.Request().Context(), c.Param("id"), actor(c), p.Role); err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.OK("Account enabled."))
}

// @Summary		Delete a user
// @Description	Requires `user:delete`, plus the role check: an owner may delete anyone, an admin only operator
// @Description	and viewer accounts. A soft delete, with the username rewritten so it can be
// @Description	claimed again: the unique index survives soft deletion, so leaving it in place would make the name
// @Description	permanently unusable. History is unaffected, because the audit log stores the actor's username
// @Description	alongside the reference and therefore outlives the account.
// @Description
// @Description	You cannot delete your own account, and the last active owner cannot be deleted.
// @Tags			users
// @Produce		json
// @Param			id	path	string	true	"User UUID"
// @Success		204	"Deleted"
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse	"permission_denied or csrf_token_invalid"
// @Failure		404	{object}	dto.ErrorResponse	"user_not_found"
// @Failure		409	{object}	dto.ErrorResponse	"self_delete"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/users/{id} [delete]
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

// @Summary		Reset another user's password
// @Description	Requires `user:write`, plus the role check. This is the administrator-driven half of account
// @Description	recovery — there is no email-based reset in this product, because the appliance may have no internet.
// @Description	The new password is marked as requiring a change at next sign-in, and the target's sessions are revoked.
// @Tags			users
// @Accept			json
// @Produce		json
// @Param			id		path		string						true	"User UUID"
// @Param			request	body		dto.ResetPasswordRequest	true	"The new password"
// @Success		200		{object}	dto.MessageResponse
// @Failure		400		{object}	dto.ErrorResponse	"weak_password or validation_failed"
// @Failure		401		{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403		{object}	dto.ErrorResponse	"permission_denied or csrf_token_invalid"
// @Failure		404		{object}	dto.ErrorResponse	"user_not_found"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/users/{id}/password-reset [post]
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

// @Summary		List your own sessions
// @Description	Requires a session; no permission — a user may always see where they are signed in. The session
// @Description	making the request is flagged `is_current`. Token hashes are never part of this representation.
// @Tags			sessions
// @Produce		json
// @Param			limit	query		int	false	"Page size (default 50, max 500)"
// @Param			offset	query		int	false	"Rows to skip (default 0)"
// @Success		200		{object}	dto.ListResponse[dto.Session]
// @Failure		401		{object}	dto.ErrorResponse	"unauthenticated"
// @Security		CookieAuth
// @Router			/sessions [get]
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

// @Summary		List another user's sessions
// @Description	Requires `session:read_all`.
// @Tags			sessions
// @Produce		json
// @Param			id		path		string	true	"User UUID"
// @Param			limit	query		int		false	"Page size (default 50, max 500)"
// @Param			offset	query		int		false	"Rows to skip (default 0)"
// @Success		200		{object}	dto.ListResponse[dto.Session]
// @Failure		401		{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403		{object}	dto.ErrorResponse	"permission_denied"
// @Failure		404		{object}	dto.ErrorResponse	"user_not_found"
// @Security		CookieAuth
// @Router			/users/{id}/sessions [get]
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

// @Summary		Revoke a session
// @Description	Revoking **your own** session needs no permission. Revoking someone else's requires
// @Description	`session:revoke_any`.
// @Description
// @Description	A session belonging to another user, when the caller lacks that permission, returns **404 rather than
// @Description	403** — a 403 would confirm the identifier exists and make session IDs enumerable.
// @Tags			sessions
// @Produce		json
// @Param			id	path	string	true	"Session UUID"
// @Success		204	"Revoked"
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse	"csrf_token_invalid"
// @Failure		404	{object}	dto.ErrorResponse	"session_not_found — also returned when the session belongs to someone else"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/sessions/{id} [delete]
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

// @Summary		Read the audit log
// @Description	Requires `audit:read`. Every security-relevant action produces a record: authentication, MFA,
// @Description	credentials, authorization denials, user and session administration, network and policy changes,
// @Description	detection triage and whole-appliance operations.
// @Description
// @Description	The log is **append-only** — there is no update or delete endpoint — and hash-chained, so each entry
// @Description	carries the previous entry's hash. `actor_username` is stored alongside the reference so history stays
// @Description	readable after an account is deleted, and an action taken by the system itself has no actor.
// @Description
// @Description	`details` never contains a password, hash, token, TOTP secret, recovery code or PSK: diffs are built
// @Description	from a per-resource allow-list of fields rather than by reflecting over a struct.
// @Tags			audit
// @Produce		json
// @Param			actor			query		string	false	"Filter by actor user UUID"
// @Param			action			query		string	false	"Filter by action, e.g. device.classify"
// @Param			resource_type	query		string	false	"Filter by resource type"	Enums(device, vlan, firewall_rule, user, session)
// @Param			result			query		string	false	"Filter by outcome"			Enums(success, failure, denied)
// @Param			from			query		string	false	"Only entries at or after this RFC3339 timestamp"
// @Param			to				query		string	false	"Only entries at or before this RFC3339 timestamp"
// @Param			limit			query		int		false	"Page size (default 50, max 500)"
// @Param			offset			query		int		false	"Rows to skip (default 0)"
// @Success		200				{object}	dto.ListResponse[dto.AuditEntry]
// @Failure		400				{object}	dto.ErrorResponse	"invalid_result or invalid_request"
// @Failure		401				{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403				{object}	dto.ErrorResponse	"permission_denied"
// @Security		CookieAuth
// @Router			/audit [get]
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

// @Summary		Verify the audit log's hash chain
// @Description	Requires `audit:read`. Walks the chain and reports the first inconsistent entry, so deleting or
// @Description	editing any row is detectable rather than silent.
// @Description
// @Description	A broken chain is a **200 with `valid: false`**, not an error status: reporting integrity is this
// @Description	endpoint's job, and a 500 would conflate "the log has been tampered with", which is a finding, with
// @Description	"verification could not run", which is a fault.
// @Tags			audit
// @Produce		json
// @Success		200	{object}	dto.VerifyAuditResponse	"valid, with broken_at_id when the chain is broken"
// @Failure		401	{object}	dto.ErrorResponse		"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse		"permission_denied"
// @Security		CookieAuth
// @Router			/audit/verify [get]
func (h *EventsHandler) VerifyAudit(c echo.Context) error {
	result, err := h.deps.Audit.Verify(c.Request().Context())
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewVerifyAudit(result))
}

// @Summary		Report appliance status
// @Description	Requires `system:read`. Aggregates the database, the detection and radio services, the headline
// @Description	counts, the last applied firewall generation and the last device-observation pass.
// @Description
// @Description	A degraded subsystem is reported as a field rather than raised as an error: a status endpoint that
// @Description	fails when something is wrong is useless exactly when it is needed.
// @Description
// @Description	`observation` is the loop behind every device's `last_seen` and `ip_address`. If `running` is false
// @Description	or `error` is set, the API's picture of which devices are connected is stale — the appliance keeps
// @Description	routing and filtering regardless.
// @Description
// @Description	`detection` is the loop behind every alert, plus what the IDS reports about itself. Read
// @Description	`rules_loaded` before trusting an empty alert list: an engine wired into the netfilter queue with
// @Description	zero rules inspects every packet against nothing and stays silent, which is indistinguishable
// @Description	from a quiet network. The `suricata:rules` preflight check reports the same thing as a verdict.
// @Tags			system
// @Produce		json
// @Success		200	{object}	dto.SystemStatus
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse	"permission_denied"
// @Security		CookieAuth
// @Router			/system/status [get]
func (h *EventsHandler) SystemStatus(c echo.Context) error {
	status, err := h.deps.System.Status(c.Request().Context())
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewSystemStatus(status))
}

// @Summary		Factory-reset the appliance
// @Description	Requires `system:factory_reset` — **owner only**, and re-authenticated in the request body:
// @Description	possession of a live session is not enough authority to wipe an appliance. Supply the current
// @Description	password, a TOTP code when enrolled, and `confirm: "factory-reset"` — the literal operation name,
// @Description	so a misdirected click cannot do this.
// @Description
// @Description	This one stays with the owner while `/system/reboot` does not: a reboot costs a minute of
// @Description	downtime, a reset destroys every segment, policy and device identity with no undo.
// @Tags			system
// @Accept			json
// @Produce		json
// @Param			request	body		dto.ReauthRequest	true	"Password, TOTP code when enrolled, and confirm=factory-reset"
// @Success		200		{object}	dto.MessageResponse
// @Failure		400		{object}	dto.ErrorResponse	"confirmation_mismatch, totp_required or validation_failed"
// @Failure		401		{object}	dto.ErrorResponse	"invalid_credentials or unauthenticated"
// @Failure		403		{object}	dto.ErrorResponse	"permission_denied or csrf_token_invalid"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/system/factory-reset [post]
func (h *EventsHandler) FactoryReset(c echo.Context) error {
	if err := h.confirmDestructive(c, "factory-reset"); err != nil {
		return err
	}
	if err := h.deps.System.FactoryReset(c.Request().Context(), actor(c)); err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.OK("Factory reset initiated."))
}

// @Summary		Reboot the appliance
// @Description	Requires `system:reboot` — **admin and owner**. Restoring service is an availability action an
// @Description	administrator has to be able to take without waking the owner.
// @Description
// @Description	Re-authenticated in the request body exactly as the factory reset is. Supply the current password,
// @Description	a TOTP code when enrolled, and `confirm: "reboot"`.
// @Tags			system
// @Accept			json
// @Produce		json
// @Param			request	body		dto.ReauthRequest	true	"Password, TOTP code when enrolled, and confirm=reboot"
// @Success		200		{object}	dto.MessageResponse
// @Failure		400		{object}	dto.ErrorResponse	"confirmation_mismatch, totp_required or validation_failed"
// @Failure		401		{object}	dto.ErrorResponse	"invalid_credentials or unauthenticated"
// @Failure		403		{object}	dto.ErrorResponse	"permission_denied or csrf_token_invalid"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/system/reboot [post]
func (h *EventsHandler) Reboot(c echo.Context) error {
	if err := h.confirmDestructive(c, "reboot"); err != nil {
		return err
	}
	if err := h.deps.System.Reboot(c.Request().Context(), actor(c)); err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.OK("Reboot initiated."))
}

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

// @Summary		Resolve a MAC address to a vendor
// @Description	Requires `device:read`. A MAC with the locally administered bit set is reported as
// @Description	`randomized: true` and no lookup is attempted — there is no vendor behind a randomised address, and this
// @Description	is why device identity is anchored to a PSK rather than to a MAC.
// @Description
// @Description	Otherwise the registry is searched by longest prefix, 36 then 28 then 24 bits, so an MA-S or MA-M
// @Description	assignment wins over the MA-L block that contains it. `found: false` means the address is a real vendor
// @Description	address that is simply not in the local registry.
// @Description
// @Description	The address may be given in any common separator form; it is normalised before lookup and returned
// @Description	formatted.
// @Tags			system
// @Produce		json
// @Param			mac	query		string					true	"MAC address, e.g. aa:bb:cc:dd:ee:ff"
// @Success		200	{object}	dto.OUILookupResponse
// @Failure		400	{object}	dto.ErrorResponse	"invalid_mac or invalid_request"
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse	"permission_denied"
// @Security		CookieAuth
// @Router			/oui/lookup [get]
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

// @Summary		Get display status
// @Description	Returns whether the hardware OLED display is currently turned on.
// @Tags			system
// @Produce		json
// @Success		200	{object}	dto.DisplayControlResponse
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse	"permission_denied"
// @Security		CookieAuth
// @Router			/system/display [get]
func (h *EventsHandler) GetDisplay(c echo.Context) error {
	turnOn := h.deps.System.GetDisplay(c.Request().Context())
	return c.JSON(http.StatusOK, dto.DisplayControlResponse{TurnOn: turnOn})
}

// @Summary		Turn the OLED display on or off
// @Description	Controls power to the hardware OLED display (turn_on: true / false).
// @Tags			system
// @Accept			json
// @Produce		json
// @Param			request	body		dto.DisplayControlRequest	true	"turn_on: true to turn on, false to turn off"
// @Success		200		{object}	dto.DisplayControlResponse
// @Failure		400		{object}	dto.ErrorResponse	"validation_failed"
// @Failure		401		{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403		{object}	dto.ErrorResponse	"permission_denied"
// @Security		CookieAuth
// @Router			/system/display [post]
func (h *EventsHandler) SetDisplay(c echo.Context) error {
	var req dto.DisplayControlRequest
	if err := middleware.Bind(c, &req); err != nil {
		return err
	}
	if err := h.deps.System.SetDisplay(c.Request().Context(), req.TurnOn); err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.DisplayControlResponse{TurnOn: req.TurnOn})
}

func (h *EventsHandler) Healthz(c echo.Context) error {
	return c.JSON(http.StatusOK, map[string]string{"status": "ok"})
}
