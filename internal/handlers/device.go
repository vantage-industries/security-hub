package handlers

import (
	"net/http"

	"github.com/labstack/echo/v4"

	"security-hub/internal/dto"
	"security-hub/internal/middleware"
	"security-hub/internal/models"
	"security-hub/internal/repository"
	"security-hub/internal/service"
)

// DeviceHandler serves the device surface, plus onboarding and quarantine, which are projections
// over the same aggregate (DECISIONS.md A22).
type DeviceHandler struct {
	deps Deps
}

func NewDeviceHandler(deps Deps) *DeviceHandler { return &DeviceHandler{deps: deps} }

func (h *DeviceHandler) List(c echo.Context) error {
	p := page(c)
	filter := repository.DeviceFilter{Search: c.QueryParam("search"), Active: boolQuery(c, "active")}

	if raw := c.QueryParam("vlan"); raw != "" {
		vid, err := uintQuery(raw)
		if err != nil {
			return err
		}
		filter.VLANID = &vid
	}
	if raw := c.QueryParam("classification"); raw != "" {
		class := models.Classification(raw)
		if !class.Valid() {
			return apiBadRequest("invalid_classification", "Unknown classification.")
		}
		filter.Classification = &class
	}

	devices, total, err := h.deps.Device.List(c.Request().Context(), filter, p.Limit, p.Offset)
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewListResponse(dto.NewDevices(devices), int(total), p.Limit, p.Offset))
}

func (h *DeviceHandler) Get(c echo.Context) error {
	device, err := h.deps.Device.Get(c.Request().Context(), c.Param("id"))
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewDevice(device))
}

func (h *DeviceHandler) Update(c echo.Context) error {
	var req dto.UpdateDeviceRequest
	if err := middleware.Bind(c, &req); err != nil {
		return err
	}
	device, err := h.deps.Device.Update(c.Request().Context(), c.Param("id"), service.UpdateRequest{
		DisplayName: req.DisplayName, Notes: req.Notes, Actor: actor(c),
	})
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewDevice(device))
}

func (h *DeviceHandler) Delete(c echo.Context) error {
	if err := h.deps.Device.Delete(c.Request().Context(), c.Param("id"), actor(c)); err != nil {
		return translate(err)
	}
	return c.NoContent(http.StatusNoContent)
}

// Classify is the reclassification entry point (CLAUDE.md 8, 13.10).
func (h *DeviceHandler) Classify(c echo.Context) error {
	var req dto.ClassifyDeviceRequest
	if err := middleware.Bind(c, &req); err != nil {
		return err
	}

	result, err := h.deps.Classification.Classify(c.Request().Context(), service.ClassifyRequest{
		DeviceID:       c.Param("id"),
		TargetVLANID:   req.VLANID,
		Classification: models.Classification(req.Classification),
		By:             models.ByUser,
		Actor:          actor(c),
	})
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.ClassifyResponse{
		Device: dto.NewDevice(result.Device), PreviousVLAN: result.PreviousVLAN,
		NewLeaseIP: result.NewLeaseIP, RulesApplied: result.RulesApplied,
		Generation: result.Generation,
	})
}

func (h *DeviceHandler) Sessions(c echo.Context) error {
	p := page(c)
	sessions, total, err := h.deps.Device.ListSessions(c.Request().Context(), c.Param("id"), p.Limit, p.Offset)
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewListResponse(dto.NewDeviceSessions(sessions), int(total), p.Limit, p.Offset))
}

// RotatePSK issues a new PSK and returns it once.
func (h *DeviceHandler) RotatePSK(c echo.Context) error {
	psk, err := h.deps.Device.RotatePSK(c.Request().Context(), c.Param("id"), actor(c))
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.RotatePSKResponse{
		PSK: psk,
		Warning: "This key is shown once and is not stored. " +
			"Configure the device now or rotate again.",
	})
}

func (h *DeviceHandler) RevokePSK(c echo.Context) error {
	if err := h.deps.Device.RevokePSK(c.Request().Context(), c.Param("id"), actor(c)); err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.OK("PSK revoked. The device can no longer associate."))
}

func (h *DeviceHandler) SetStaticIP(c echo.Context) error {
	var req dto.StaticIPRequest
	if err := middleware.Bind(c, &req); err != nil {
		return err
	}
	if err := h.deps.Device.SetStaticIP(c.Request().Context(),
		c.Param("id"), req.IPAddress, actor(c)); err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.OK("Reservation set."))
}

func (h *DeviceHandler) ClearStaticIP(c echo.Context) error {
	if err := h.deps.Device.ClearStaticIP(c.Request().Context(), c.Param("id"), actor(c)); err != nil {
		return translate(err)
	}
	return c.NoContent(http.StatusNoContent)
}

func (h *DeviceHandler) GrantInternetWindow(c echo.Context) error {
	var req dto.InternetWindowRequest
	if err := middleware.Bind(c, &req); err != nil {
		return err
	}
	rule, err := h.deps.Device.GrantInternetWindow(c.Request().Context(),
		c.Param("id"), req.Minutes, actor(c))
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusCreated, dto.NewFirewallRule(rule))
}

func (h *DeviceHandler) RevokeInternetWindow(c echo.Context) error {
	if err := h.deps.Device.RevokeInternetWindow(c.Request().Context(),
		c.Param("id"), actor(c)); err != nil {
		return translate(err)
	}
	return c.NoContent(http.StatusNoContent)
}

// ListPendingOnboarding backs GET /onboarding/pending.
func (h *DeviceHandler) ListPendingOnboarding(c echo.Context) error {
	p := page(c)
	devices, total, err := h.deps.Onboarding.ListPending(c.Request().Context(), p.Limit, p.Offset)
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewListResponse(dto.NewDevices(devices), int(total), p.Limit, p.Offset))
}

func (h *DeviceHandler) ApproveOnboarding(c echo.Context) error {
	var req dto.ApproveOnboardingRequest
	if err := middleware.Bind(c, &req); err != nil {
		return err
	}
	result, err := h.deps.Onboarding.Approve(c.Request().Context(), service.ApproveRequest{
		DeviceID: c.Param("id"), TargetVLANID: req.VLANID,
		DisplayName: req.DisplayName, Actor: actor(c),
	})
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.ClassifyResponse{
		Device: dto.NewDevice(result.Device), PreviousVLAN: result.PreviousVLAN,
		NewLeaseIP: result.NewLeaseIP, RulesApplied: result.RulesApplied,
		Generation: result.Generation,
	})
}

func (h *DeviceHandler) RejectOnboarding(c echo.Context) error {
	if err := h.deps.Onboarding.Reject(c.Request().Context(), c.Param("id"), actor(c)); err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.OK("Device rejected and its PSK revoked."))
}

// ListQuarantine backs GET /quarantine — everything in VLAN 5, whoever put it there.
func (h *DeviceHandler) ListQuarantine(c echo.Context) error {
	p := page(c)
	devices, total, err := h.deps.Alert.ListQuarantine(c.Request().Context(), p.Limit, p.Offset)
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewListResponse(dto.NewDevices(devices), int(total), p.Limit, p.Offset))
}

func (h *DeviceHandler) ReleaseQuarantine(c echo.Context) error {
	var req dto.ReleaseQuarantineRequest
	if err := middleware.Bind(c, &req); err != nil {
		return err
	}
	result, err := h.deps.Alert.Release(c.Request().Context(),
		c.Param("device_id"), req.TargetVLANID, actor(c))
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.ClassifyResponse{
		Device: dto.NewDevice(result.Device), PreviousVLAN: result.PreviousVLAN,
		NewLeaseIP: result.NewLeaseIP, RulesApplied: result.RulesApplied,
		Generation: result.Generation,
	})
}

func (h *DeviceHandler) Leases(c echo.Context) error {
	p := page(c)
	leases, total, err := h.deps.Device.ListLeases(c.Request().Context(), c.Param("id"), p.Limit, p.Offset)
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewListResponse(dto.NewLeases(leases), int(total), p.Limit, p.Offset))
}

func (h *DeviceHandler) Fingerprints(c echo.Context) error {
	p := page(c)
	fps, total, err := h.deps.Device.ListFingerprints(c.Request().Context(), c.Param("id"), p.Limit, p.Offset)
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewListResponse(dto.NewFingerprints(fps), int(total), p.Limit, p.Offset))
}

// Domains and Alerts are device sub-resources but carry the dns:read and alert:read permissions
// respectively (CLAUDE.md 8), so they are separate routes with their own middleware.
func (h *DeviceHandler) Domains(c echo.Context) error {
	p := page(c)
	domains, total, err := h.deps.DNS.ListForDevice(c.Request().Context(), c.Param("id"), p.Limit, p.Offset)
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewListResponse(dto.NewDNSDomains(domains), int(total), p.Limit, p.Offset))
}

func (h *DeviceHandler) Alerts(c echo.Context) error {
	p := page(c)
	alerts, total, err := h.deps.Alert.ListForDevice(c.Request().Context(), c.Param("id"), p.Limit, p.Offset)
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewListResponse(dto.NewAlerts(alerts), int(total), p.Limit, p.Offset))
}
