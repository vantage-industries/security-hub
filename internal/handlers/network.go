package handlers

import (
	"net/http"
	"time"

	"github.com/labstack/echo/v4"

	"security-hub/internal/dto"
	"security-hub/internal/middleware"
	"security-hub/internal/models"
	"security-hub/internal/repository"
	"security-hub/internal/service"
)

type NetworkHandler struct {
	deps Deps
}

func NewNetworkHandler(deps Deps) *NetworkHandler { return &NetworkHandler{deps: deps} }

// @Summary		List network segments
// @Description	Requires `vlan:read`. All eight segments, including VLAN 99, which is reserved and carries
// @Description	`is_deployed: false` — devices cannot be placed in it. Unpaginated: the set is fixed and small.
// @Tags			vlans
// @Produce		json
// @Success		200	{object}	dto.ListResponse[dto.VLAN]
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse	"permission_denied"
// @Security		CookieAuth
// @Router			/vlans [get]
func (h *NetworkHandler) ListVLANs(c echo.Context) error {
	vlans, total, err := h.deps.Network.ListVLANs(c.Request().Context())
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewListResponse(dto.NewVLANs(vlans), int(total), len(vlans), 0))
}

// @Summary		Get one network segment
// @Description	Requires `vlan:read`. The VLAN ID matches the third octet of the segment's subnet.
// @Tags			vlans
// @Produce		json
// @Param			vid	path		int	true	"VLAN ID"	Enums(5, 10, 20, 30, 40, 50, 60, 99)
// @Success		200	{object}	dto.VLAN
// @Failure		400	{object}	dto.ErrorResponse	"invalid_request"
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse	"permission_denied"
// @Failure		404	{object}	dto.ErrorResponse	"vlan_not_found"
// @Security		CookieAuth
// @Router			/vlans/{vid} [get]
func (h *NetworkHandler) GetVLAN(c echo.Context) error {
	vid, err := uintParam(c, "vid")
	if err != nil {
		return err
	}
	vlan, err := h.deps.Network.GetVLAN(c.Request().Context(), vid)
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewVLAN(vlan))
}

// @Summary		Update a network segment
// @Description	Requires `vlan:update`. The addressing scheme is fixed and not editable; what can change is the
// @Description	label, client isolation and which policy profile the segment uses.
// @Description
// @Description	A missing `policy_profile_id` and an explicit null are indistinguishable once decoded, so detaching a
// @Description	profile is expressed by sending `detach_profile: true` rather than by sending a null.
// @Tags			vlans
// @Accept			json
// @Produce		json
// @Param			vid		path		int						true	"VLAN ID"
// @Param			request	body		dto.UpdateVLANRequest	true	"Fields to change"
// @Success		200		{object}	dto.VLAN
// @Failure		400		{object}	dto.ErrorResponse	"validation_failed or invalid_request"
// @Failure		401		{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403		{object}	dto.ErrorResponse	"permission_denied or csrf_token_invalid"
// @Failure		404		{object}	dto.ErrorResponse	"vlan_not_found or policy_profile_not_found"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/vlans/{vid} [patch]
func (h *NetworkHandler) UpdateVLAN(c echo.Context) error {
	vid, err := uintParam(c, "vid")
	if err != nil {
		return err
	}
	var req dto.UpdateVLANRequest
	if err := middleware.Bind(c, &req); err != nil {
		return err
	}

	svcReq := service.UpdateVLANRequest{
		DisplayName: req.DisplayName, ClientIsolation: req.ClientIsolation, Actor: actor(c),
	}
	switch {
	case req.DetachProfile:
		var none *uint
		svcReq.PolicyProfileID = &none
	case req.PolicyProfileID != nil:
		svcReq.PolicyProfileID = &req.PolicyProfileID
	}

	vlan, err := h.deps.Network.UpdateVLAN(c.Request().Context(), vid, svcReq)
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewVLAN(vlan))
}

// @Summary		List the devices in a segment
// @Description	Requires `device:read` — the permission follows the data returned, not the VLAN the path names.
// @Tags			vlans
// @Produce		json
// @Param			vid		path		int	true	"VLAN ID"
// @Param			limit	query		int	false	"Page size (default 50, max 500)"
// @Param			offset	query		int	false	"Rows to skip (default 0)"
// @Success		200		{object}	dto.ListResponse[dto.Device]
// @Failure		400		{object}	dto.ErrorResponse	"invalid_request"
// @Failure		401		{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403		{object}	dto.ErrorResponse	"permission_denied"
// @Failure		404		{object}	dto.ErrorResponse	"vlan_not_found"
// @Security		CookieAuth
// @Router			/vlans/{vid}/devices [get]
func (h *NetworkHandler) ListVLANDevices(c echo.Context) error {
	vid, err := uintParam(c, "vid")
	if err != nil {
		return err
	}
	p := page(c)
	devices, total, err := h.deps.Network.ListDevicesByVLAN(c.Request().Context(), vid, p.Limit, p.Offset)
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewListResponse(dto.NewDevices(devices), int(total), p.Limit, p.Offset))
}

// @Summary		List policy profiles
// @Description	Requires `policy:read`. A profile is a named set of rule templates; assigning one to a VLAN is what
// @Description	makes reclassification materialise the right firewall rules. Built-in profiles cannot be deleted.
// @Description	Unpaginated: the set is small.
// @Tags			policies
// @Produce		json
// @Success		200	{object}	dto.ListResponse[dto.PolicyProfile]
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse	"permission_denied"
// @Security		CookieAuth
// @Router			/policy-profiles [get]
func (h *NetworkHandler) ListPolicyProfiles(c echo.Context) error {
	profiles, total, err := h.deps.Network.ListPolicyProfiles(c.Request().Context())
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewListResponse(dto.NewPolicyProfiles(profiles), int(total), len(profiles), 0))
}

// @Summary		Get one policy profile
// @Description	Requires `policy:read`. Includes the profile's rule templates.
// @Tags			policies
// @Produce		json
// @Param			id	path		int	true	"Policy profile ID"
// @Success		200	{object}	dto.PolicyProfile
// @Failure		400	{object}	dto.ErrorResponse	"invalid_request"
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse	"permission_denied"
// @Failure		404	{object}	dto.ErrorResponse	"policy_profile_not_found"
// @Security		CookieAuth
// @Router			/policy-profiles/{id} [get]
func (h *NetworkHandler) GetPolicyProfile(c echo.Context) error {
	id, err := uintParam(c, "id")
	if err != nil {
		return err
	}
	profile, err := h.deps.Network.GetPolicyProfile(c.Request().Context(), id)
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewPolicyProfile(profile))
}

// @Summary		List a profile's rule templates
// @Description	Requires `policy:read`. These are templates, not enforced rules: they are materialised into
// @Description	firewall rules per VLAN, and each materialised rule points back at the template it came from, which is
// @Description	what makes GET /firewall/deviations possible.
// @Tags			policies
// @Produce		json
// @Param			id	path		int	true	"Policy profile ID"
// @Success		200	{object}	dto.ListResponse[dto.PolicyRule]
// @Failure		400	{object}	dto.ErrorResponse	"invalid_request"
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse	"permission_denied"
// @Failure		404	{object}	dto.ErrorResponse	"policy_profile_not_found"
// @Security		CookieAuth
// @Router			/policy-profiles/{id}/rules [get]
func (h *NetworkHandler) ListPolicyRules(c echo.Context) error {
	id, err := uintParam(c, "id")
	if err != nil {
		return err
	}
	rules, total, err := h.deps.Network.ListPolicyRules(c.Request().Context(), id)
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewListResponse(dto.NewPolicyRules(rules), int(total), len(rules), 0))
}

// @Summary		List enforced firewall rules
// @Description	Requires `firewall:read`. By default only **active** rules are returned, meaning enabled and either
// @Description	without an expiry or not yet expired. Nothing deletes expired rows — the kernel enforces expiry via
// @Description	ipset timeouts while the database records intent — so `include_expired=true` is how the history is read.
// @Description
// @Description	`origin` distinguishes a rule materialised from a profile preset, one a user wrote, and one the IDS
// @Description	added automatically; the UI needs that distinction to show deviation from the preset.
// @Tags			firewall
// @Produce		json
// @Param			scope			query		string	false	"Filter by scope"	Enums(vlan, device)
// @Param			origin			query		string	false	"Filter by where the rule came from"	Enums(profile, user, ids_auto)
// @Param			vlan_id			query		int		false	"Filter by VLAN"
// @Param			device_id		query		string	false	"Filter by device UUID"
// @Param			include_expired	query		bool	false	"Include disabled and expired rules (default false)"
// @Param			limit			query		int		false	"Page size (default 50, max 500)"
// @Param			offset			query		int		false	"Rows to skip (default 0)"
// @Success		200				{object}	dto.ListResponse[dto.FirewallRule]
// @Failure		400				{object}	dto.ErrorResponse	"invalid_scope, invalid_origin or invalid_request"
// @Failure		401				{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403				{object}	dto.ErrorResponse	"permission_denied"
// @Security		CookieAuth
// @Router			/firewall/rules [get]
func (h *NetworkHandler) ListFirewallRules(c echo.Context) error {
	p := page(c)
	filter := repository.FirewallRuleFilter{}

	if raw := c.QueryParam("scope"); raw != "" {
		scope := models.RuleScope(raw)
		if !scope.Valid() {
			return apiBadRequest("invalid_scope", "Unknown scope.")
		}
		filter.Scope = &scope
	}
	if raw := c.QueryParam("origin"); raw != "" {
		origin := models.RuleOrigin(raw)
		if !origin.Valid() {
			return apiBadRequest("invalid_origin", "Unknown origin.")
		}
		filter.Origin = &origin
	}
	if raw := c.QueryParam("vlan_id"); raw != "" {
		vid, err := uintQuery(raw)
		if err != nil {
			return err
		}
		filter.VLANID = &vid
	}
	if raw := c.QueryParam("device_id"); raw != "" {
		filter.DeviceID = &raw
	}
	if v := boolQuery(c, "include_expired"); v != nil {
		filter.IncludeExpired = *v
	}

	rules, total, err := h.deps.Firewall.List(c.Request().Context(), filter, p.Limit, p.Offset)
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewListResponse(dto.NewFirewallRules(rules), int(total), p.Limit, p.Offset))
}

// @Summary		Create a firewall rule
// @Description	Requires `firewall:rule:write`. The rule is always recorded with origin `user`; the field is not
// @Description	accepted from the request, because a hand-written rule laundered into the preset would be invisible to
// @Description	the deviation report.
// @Description
// @Description	Scope decides which reference is required: a `vlan` rule needs `vlan_id`, a `device` rule needs
// @Description	`device_id`. Writing a rule changes intent only — call POST /firewall/apply to install it.
// @Tags			firewall
// @Accept			json
// @Produce		json
// @Param			request	body		dto.CreateFirewallRuleRequest	true	"The rule to create"
// @Success		201		{object}	dto.FirewallRule
// @Failure		400		{object}	dto.ErrorResponse	"invalid_firewall_rule or validation_failed"
// @Failure		401		{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403		{object}	dto.ErrorResponse	"permission_denied or csrf_token_invalid"
// @Failure		404		{object}	dto.ErrorResponse	"vlan_not_found or device_not_found"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/firewall/rules [post]
func (h *NetworkHandler) CreateFirewallRule(c echo.Context) error {
	var req dto.CreateFirewallRuleRequest
	if err := middleware.Bind(c, &req); err != nil {
		return err
	}

	rule := models.FirewallRule{
		Scope: models.RuleScope(req.Scope), VLANID: req.VLANID, DeviceID: req.DeviceID,
		Priority: req.Priority, Direction: models.Direction(req.Direction),
		Protocol: req.Protocol, DstZone: req.DstZone, DstIP: req.DstIP,
		DstPort: req.DstPort, DstDomain: req.DstDomain,
		Action: models.RuleAction(req.Action), Enabled: true, Comment: req.Comment,
	}

	created, err := h.deps.Firewall.Create(c.Request().Context(), rule, actor(c))
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusCreated, dto.NewFirewallRule(created))
}

// @Summary		Update a firewall rule
// @Description	Requires `firewall:rule:write`. Profile-derived rules are rejected with 409: they are owned by their
// @Description	policy profile, and editing one in place would make the preset and the enforced ruleset disagree with
// @Description	no record of why. Edit the profile instead.
// @Description
// @Description	Omitting a field leaves it alone. Clearing a nullable field is explicit — `clear_dst_port` and
// @Description	`clear_expiry` — since a missing key and a null are indistinguishable once decoded.
// @Tags			firewall
// @Accept			json
// @Produce		json
// @Param			id		path		int								true	"Firewall rule ID"
// @Param			request	body		dto.UpdateFirewallRuleRequest	true	"Fields to change"
// @Success		200		{object}	dto.FirewallRule
// @Failure		400		{object}	dto.ErrorResponse	"invalid_firewall_rule or validation_failed"
// @Failure		401		{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403		{object}	dto.ErrorResponse	"permission_denied or csrf_token_invalid"
// @Failure		404		{object}	dto.ErrorResponse	"firewall_rule_not_found"
// @Failure		409		{object}	dto.ErrorResponse	"profile_rule_immutable"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/firewall/rules/{id} [patch]
func (h *NetworkHandler) UpdateFirewallRule(c echo.Context) error {
	id, err := uintParam(c, "id")
	if err != nil {
		return err
	}
	var req dto.UpdateFirewallRuleRequest
	if err := middleware.Bind(c, &req); err != nil {
		return err
	}

	svcReq := service.UpdateRuleRequest{
		Priority: req.Priority, Protocol: req.Protocol, DstZone: req.DstZone,
		DstIP: req.DstIP, DstDomain: req.DstDomain, Enabled: req.Enabled, Comment: req.Comment,
	}
	if req.Direction != nil {
		d := models.Direction(*req.Direction)
		svcReq.Direction = &d
	}
	if req.Action != nil {
		a := models.RuleAction(*req.Action)
		svcReq.Action = &a
	}
	switch {
	case req.ClearDstPort:
		var none *int
		svcReq.DstPort = &none
	case req.DstPort != nil:
		svcReq.DstPort = &req.DstPort
	}
	if req.ClearExpiry {
		var none *time.Time
		svcReq.ExpiresAt = &none
	}

	updated, err := h.deps.Firewall.Update(c.Request().Context(), id, svcReq, actor(c))
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewFirewallRule(updated))
}

// @Summary		Delete a firewall rule
// @Description	Requires `firewall:rule:write`. A hard delete — the trail lives in the audit log, which is
// @Description	append-only and hash-chained. Profile-derived rules are rejected with 409.
// @Tags			firewall
// @Produce		json
// @Param			id	path	int	true	"Firewall rule ID"
// @Success		204	"Deleted"
// @Failure		400	{object}	dto.ErrorResponse	"invalid_request"
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse	"permission_denied or csrf_token_invalid"
// @Failure		404	{object}	dto.ErrorResponse	"firewall_rule_not_found"
// @Failure		409	{object}	dto.ErrorResponse	"profile_rule_immutable"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/firewall/rules/{id} [delete]
func (h *NetworkHandler) DeleteFirewallRule(c echo.Context) error {
	id, err := uintParam(c, "id")
	if err != nil {
		return err
	}
	if err := h.deps.Firewall.Delete(c.Request().Context(), id, actor(c)); err != nil {
		return translate(err)
	}
	return c.NoContent(http.StatusNoContent)
}

// @Summary		Report how the enforced ruleset differs from the presets
// @Description	Requires `firewall:read`. "Diverging from the preset" has three distinct meanings, so all three are
// @Description	returned rather than one being picked:
// @Description
// @Description	- `added` — active rules a user or the IDS wrote, with no preset behind them.
// @Description	- `modified` — rules materialised from a preset whose priority, direction, protocol, port, zone, domain,
// @Description	action or enabled flag no longer matches the template, with the differing fields named.
// @Description	- `removed` — preset templates with no active materialised rule left.
// @Description
// @Description	This is what lets the UI show an operator where the appliance has drifted from its declared policy.
// @Tags			firewall
// @Produce		json
// @Success		200	{object}	dto.DeviationsResponse
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse	"permission_denied"
// @Security		CookieAuth
// @Router			/firewall/deviations [get]
func (h *NetworkHandler) Deviations(c echo.Context) error {
	dev, err := h.deps.Firewall.Deviations(c.Request().Context())
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewDeviations(dev))
}

// @Summary		Render the nftables ruleset
// @Description	Requires `firewall:read`. Renders the active rules into a syntactically valid nftables ruleset. The
// @Description	database is the source of truth and this text is the rendered artifact — never the other way around.
// @Description
// @Description	Returned as `text/plain`, not JSON: it is a configuration artifact an operator may want to diff or
// @Description	pipe to `nft -c`, and JSON escaping would make that awkward. Rendering does not install anything.
// @Tags			firewall
// @Produce		plain
// @Success		200	{string}	string	"The rendered nftables ruleset"
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse	"permission_denied"
// @Security		CookieAuth
// @Router			/firewall/preview [get]
func (h *NetworkHandler) Preview(c echo.Context) error {
	ruleset, err := h.deps.Firewall.Preview(c.Request().Context())
	if err != nil {
		return translate(err)
	}
	return c.Blob(http.StatusOK, echo.MIMETextPlainCharsetUTF8, []byte(ruleset))
}

// @Summary		Report firewall convergence
// @Description	Requires `firewall:read`. The database holds the desired ruleset generation; a reconciler converges the
// @Description	kernel toward it. This reports both numbers, whether they match, the rollback hold, and the last error —
// @Description	drift is an observable state here, never a silent one.
// @Tags			firewall
// @Produce		json
// @Success		200	{object}	dto.FirewallStatusResponse
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse	"permission_denied"
// @Security		CookieAuth
// @Router			/firewall/status [get]
func (h *NetworkHandler) FirewallStatus(c echo.Context) error {
	status, err := h.deps.Firewall.Status(c.Request().Context())
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewFirewallStatus(status))
}

// @Summary		Apply the ruleset
// @Description	Requires `firewall:apply`. Records the intent as a new desired generation and waits briefly for the
// @Description	reconciler to render and install it; a slow apply returns `sync.status: "pending"` and GET
// @Description	/firewall/status is the poll target. The installed generation is recorded with its ruleset, so
// @Description	POST /firewall/rollback has something to return to.
// @Tags			firewall
// @Produce		json
// @Success		200	{object}	dto.ApplyFirewallResponse	"The generation that was installed"
// @Failure		401	{object}	dto.ErrorResponse			"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse			"permission_denied or csrf_token_invalid"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/firewall/apply [post]
func (h *NetworkHandler) ApplyFirewall(c echo.Context) error {
	outcome, err := h.deps.Firewall.Apply(c.Request().Context(), actor(c))
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.ApplyFirewallResponse{
		Generation: outcome.Generation,
		Sync:       dto.NewFirewallSync(outcome.Sync),
	})
}

// @Summary		Roll the ruleset back to an earlier generation
// @Description	Requires `firewall:apply`. Reinstalls the ruleset recorded under the given generation. Not in the
// @Description	original route list, but the renderer has always declared a rollback and the audit log has always had an
// @Description	action for it — without a route neither was reachable.
// @Tags			firewall
// @Accept			json
// @Produce		json
// @Param			request	body		dto.RollbackRequest	true	"The generation to return to"
// @Success		200		{object}	dto.MessageResponse
// @Failure		400		{object}	dto.ErrorResponse	"validation_failed"
// @Failure		401		{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403		{object}	dto.ErrorResponse	"permission_denied or csrf_token_invalid"
// @Failure		404		{object}	dto.ErrorResponse	"firewall_generation_not_found"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/firewall/rollback [post]
func (h *NetworkHandler) RollbackFirewall(c echo.Context) error {
	var req dto.RollbackRequest
	if err := middleware.Bind(c, &req); err != nil {
		return err
	}
	if err := h.deps.Firewall.Rollback(c.Request().Context(), req.Generation, actor(c)); err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.OK("Ruleset rolled back."))
}

// @Summary		Get the radio configuration
// @Description	Requires `wifi:read`. There is exactly one SSID by design: an SSID per VLAN would break the
// @Description	reclassification flow, since a device would have to be reconfigured to move between segments. Segment
// @Description	assignment comes from the device's PSK instead.
// @Description
// @Description	`radio` reports what hostapd is actually configured with, which this API reads and never writes —
// @Description	hostapd has no `conf.d` and its config belongs to the image. When `radio.in_sync` is false,
// @Description	`radio.divergent_fields` names what the record gets wrong; the SSID matters most, because device
// @Description	enrolment tells the installer to join the *recorded* one.
// @Tags			wifi
// @Produce		json
// @Success		200	{object}	dto.WiFiSettings
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse	"permission_denied"
// @Failure		404	{object}	dto.ErrorResponse	"wifi_not_configured"
// @Security		CookieAuth
// @Router			/wifi/settings [get]
func (h *NetworkHandler) GetWiFi(c echo.Context) error {
	report, err := h.deps.Network.WiFiReport(c.Request().Context())
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewWiFiReport(report))
}

// @Summary		List the clients on the guest network
// @Description	Requires `wifi:read`. Visitors on the guest SSID, read live from dnsmasq's leases.
// @Description
// @Description	These are deliberately not devices and never will be. The guest SSID carries no per-device PSK,
// @Description	so there is no credential to anchor an identity to, and a row keyed on a MAC is exactly the
// @Description	identity MAC randomisation defeats. Nothing here can be classified, enrolled or given a rule;
// @Description	the whole segment is governed by the `guest_internet_only` profile.
// @Tags			wifi
// @Produce		json
// @Success		200	{object}	dto.ListResponse[dto.GuestClient]
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse	"permission_denied"
// @Security		CookieAuth
// @Router			/wifi/guest/clients [get]
func (h *NetworkHandler) ListGuestClients(c echo.Context) error {
	clients, err := h.deps.Network.GuestClients(c.Request().Context())
	if err != nil {
		return translate(err)
	}
	out := dto.NewGuestClients(clients)
	return c.JSON(http.StatusOK, dto.NewListResponse(out, len(out), len(out), 0))
}

// @Summary		Reveal the guest network passphrase
// @Description	Requires `wifi:guest_secret:read` — held by operator and above, deliberately not by viewer:
// @Description	revealing this hands out network access.
// @Description
// @Description	The guest passphrase is shared and printed, not per-device, and it is read out of hostapd's own
// @Description	config. There is no rotation endpoint and there should not be one: the config belongs to the image,
// @Description	and reloading it restarts a hostapd process that also serves the per-device-PSK BSS, dropping every
// @Description	enrolled device off the network.
// @Description
// @Description	Each reveal appends a `wifi.guest_credential_read` audit entry naming the actor. The passphrase
// @Description	appears in this response only — never in a log line and never in the audit details.
// @Tags			wifi
// @Produce		json
// @Success		200	{object}	dto.GuestCredential
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse	"permission_denied"
// @Failure		404	{object}	dto.ErrorResponse	"guest_secret_unreadable"
// @Security		CookieAuth
// @Router			/wifi/guest/credential [get]
func (h *NetworkHandler) GetGuestCredential(c echo.Context) error {
	cred, err := h.deps.Network.GuestCredential(c.Request().Context(), actor(c))
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewGuestCredential(cred))
}

// UpdateWiFi is NOT routed — see registerWiFiRoutes. The swaggo annotations are deliberately
// absent with it: an endpoint documented but unregistered is the same lie this whole path was
// fixed for. It survives because the service half it calls is real and tested; wiring it back up
// is one line in routes.go plus restoring the annotations.
//
// Only `ssid`, `min_psk_entropy` and `device_psk_length` are writable. `security_mode`,
// `pmf_enabled`, `pmf_required`, `channel` and `band` are refused with `wifi_radio_read_only` —
// they live in hostapd's own config, which belongs to the image.
func (h *NetworkHandler) UpdateWiFi(c echo.Context) error {
	var req dto.UpdateWiFiRequest
	if err := middleware.Bind(c, &req); err != nil {
		return err
	}
	settings, err := h.deps.Network.UpdateWiFi(c.Request().Context(), service.UpdateWiFiRequest{
		SSID: req.SSID, SecurityMode: req.SecurityMode,
		PMFEnabled: req.PMFEnabled, PMFRequired: req.PMFRequired,
		MinPSKEntropy: req.MinPSKEntropy, DevicePSKLength: req.DevicePSKLength,
		Channel: req.Channel, Band: req.Band,
		Actor: actor(c),
	})
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewWiFiSettings(settings))
}
