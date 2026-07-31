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

// NetworkHandler serves VLANs, policy profiles, the firewall and WiFi.
type NetworkHandler struct {
	deps Deps
}

func NewNetworkHandler(deps Deps) *NetworkHandler { return &NetworkHandler{deps: deps} }

func (h *NetworkHandler) ListVLANs(c echo.Context) error {
	vlans, total, err := h.deps.Network.ListVLANs(c.Request().Context())
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewListResponse(dto.NewVLANs(vlans), int(total), len(vlans), 0))
}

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
	// The double pointer distinguishes "leave the profile alone" from "detach it": a plain nil
	// would collapse both into the same request.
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

func (h *NetworkHandler) ListPolicyProfiles(c echo.Context) error {
	profiles, total, err := h.deps.Network.ListPolicyProfiles(c.Request().Context())
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewListResponse(dto.NewPolicyProfiles(profiles), int(total), len(profiles), 0))
}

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
	// Nullable columns need the extra level of indirection, so "clear this" is expressible.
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

// Deviations reports how the enforced ruleset differs from the presets (DECISIONS.md A19).
func (h *NetworkHandler) Deviations(c echo.Context) error {
	dev, err := h.deps.Firewall.Deviations(c.Request().Context())
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewDeviations(dev))
}

// Preview renders the ruleset as nftables text (CLAUDE.md 13.11).
//
// Returned as text/plain rather than wrapped in JSON: it is a configuration artifact an operator
// may want to diff or pipe to `nft -c`, and JSON escaping would make that awkward.
func (h *NetworkHandler) Preview(c echo.Context) error {
	ruleset, err := h.deps.Firewall.Preview(c.Request().Context())
	if err != nil {
		return translate(err)
	}
	return c.Blob(http.StatusOK, echo.MIMETextPlainCharsetUTF8, []byte(ruleset))
}

func (h *NetworkHandler) ApplyFirewall(c echo.Context) error {
	generation, err := h.deps.Firewall.Apply(c.Request().Context(), actor(c))
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.ApplyFirewallResponse{Generation: generation})
}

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

func (h *NetworkHandler) GetWiFi(c echo.Context) error {
	settings, err := h.deps.Network.GetWiFiSettings(c.Request().Context())
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewWiFiSettings(settings))
}

func (h *NetworkHandler) UpdateWiFi(c echo.Context) error {
	var req dto.UpdateWiFiRequest
	if err := middleware.Bind(c, &req); err != nil {
		return err
	}
	settings, err := h.deps.Network.UpdateWiFi(c.Request().Context(), service.UpdateWiFiRequest{
		SSID: req.SSID, SecurityMode: req.SecurityMode,
		PMFEnabled: req.PMFEnabled, PMFRequired: req.PMFRequired,
		MinPSKEntropy: req.MinPSKEntropy, Channel: req.Channel, Band: req.Band,
		Actor: actor(c),
	})
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewWiFiSettings(settings))
}
