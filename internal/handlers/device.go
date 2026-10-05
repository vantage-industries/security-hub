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

type DeviceHandler struct {
	deps Deps
}

func NewDeviceHandler(deps Deps) *DeviceHandler { return &DeviceHandler{deps: deps} }

// @Summary		List devices
// @Description	Requires `device:read`. Soft-deleted devices are excluded.
// @Description
// @Description	Three different questions can be asked of this list, and they are deliberately separate filters:
// @Description	`active` is the **administrative** flag — whether the device is enabled at all. `connected` is
// @Description	**observed** — whether hostapd reports an open association right now, maintained by the device
// @Description	observer. `seen_since` is **historical** — devices whose `last_seen` falls at or after an RFC3339
// @Description	timestamp, which is how you ask "what has been on this network in the last week".
// @Description
// @Description	A device that has never associated has a null `last_seen` and matches no `seen_since`. Most IoT
// @Description	hardware sleeps, so `active=true&connected=false` is the normal state, not a fault.
// @Tags			devices
// @Produce		json
// @Param			vlan			query		int		false	"Filter by VLAN ID"
// @Param			classification	query		string	false	"Filter by classification"	Enums(quarantine, trusted, guest, cloud_native, cam, iot, services)
// @Param			active			query		bool	false	"Filter by the administrative enabled flag"
// @Param			connected		query		bool	false	"Filter by an open association — on the network right now"
// @Param			seen_since		query		string	false	"Only devices last seen at or after this RFC3339 timestamp"
// @Param			search			query		string	false	"Substring match on display name, vendor or model"
// @Param			limit			query		int		false	"Page size (default 50, max 500)"
// @Param			offset			query		int		false	"Rows to skip (default 0)"
// @Success		200				{object}	dto.ListResponse[dto.Device]
// @Failure		400				{object}	dto.ErrorResponse	"invalid_classification or invalid_request"
// @Failure		401				{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403				{object}	dto.ErrorResponse	"permission_denied"
// @Security		CookieAuth
// @Router			/devices [get]
func (h *DeviceHandler) List(c echo.Context) error {
	p := page(c)
	filter := repository.DeviceFilter{
		Search:    c.QueryParam("search"),
		Active:    boolQuery(c, "active"),
		Connected: boolQuery(c, "connected"),
	}

	if raw := c.QueryParam("seen_since"); raw != "" {
		since, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return apiBadRequest(codeInvalidRequest, "seen_since must be an RFC3339 timestamp.")
		}
		filter.SeenSince = &since
	}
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

// @Summary		Get one device
// @Description	Requires `device:read`. Includes the device's known MAC addresses. `has_psk` reports whether a
// @Description	credential is currently issued without disclosing its identifier, and the PSK secret itself is never
// @Description	returned here — only POST /devices/{id}/psk/rotate ever shows one.
// @Tags			devices
// @Produce		json
// @Param			id	path		string	true	"Device UUID"
// @Success		200	{object}	dto.Device
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse	"permission_denied"
// @Failure		404	{object}	dto.ErrorResponse	"device_not_found"
// @Security		CookieAuth
// @Router			/devices/{id} [get]
func (h *DeviceHandler) Get(c echo.Context) error {
	device, err := h.deps.Device.Get(c.Request().Context(), c.Param("id"))
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewDevice(device))
}

// @Summary		Update a device's label and notes
// @Description	Requires `device:update`. Only the two user-authored fields are editable here; the VLAN and
// @Description	classification move through POST /devices/{id}/classify, which is transactional.
// @Description	Omitting a field leaves it alone; sending it empty clears it.
// @Tags			devices
// @Accept			json
// @Produce		json
// @Param			id		path		string					true	"Device UUID"
// @Param			request	body		dto.UpdateDeviceRequest	true	"Fields to change"
// @Success		200		{object}	dto.Device
// @Failure		400		{object}	dto.ErrorResponse	"validation_failed"
// @Failure		401		{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403		{object}	dto.ErrorResponse	"permission_denied or csrf_token_invalid"
// @Failure		404		{object}	dto.ErrorResponse	"device_not_found"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/devices/{id} [patch]
func (h *DeviceHandler) Update(c echo.Context) error {
	var req dto.UpdateDeviceRequest
	if err := middleware.Bind(c, &req); err != nil {
		return err
	}
	device, err := h.deps.Device.Update(c.Request().Context(), c.Param("id"), service.UpdateRequest{
		DisplayName: req.DisplayName,
		VendorName:  req.VendorName,
		ModelName:   req.ModelName,
		Notes:       req.Notes,
		Actor:       actor(c),
	})
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewDevice(device))
}

// @Summary		Delete a device
// @Description	Requires `device:delete`. A **soft** delete: the row is retained so the audit trail and history view
// @Description	still resolve it. The service additionally closes the current lease, ends open sessions, disables
// @Description	device-scoped firewall rules and revokes the PSK, and hard-deletes the MAC rows so the same hardware
// @Description	can be onboarded again without colliding on the unique index.
// @Tags			devices
// @Produce		json
// @Param			id	path	string	true	"Device UUID"
// @Success		204	"Deleted"
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse	"permission_denied or csrf_token_invalid"
// @Failure		404	{object}	dto.ErrorResponse	"device_not_found"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/devices/{id} [delete]
func (h *DeviceHandler) Delete(c echo.Context) error {
	if err := h.deps.Device.Delete(c.Request().Context(), c.Param("id"), actor(c)); err != nil {
		return translate(err)
	}
	return c.NoContent(http.StatusNoContent)
}

// @Summary		Move a device to another segment
// @Description	Requires `device:classify`. The core reclassification flow, executed as **one transaction**:
// @Description	the device's VLAN and classification are updated, the current lease is closed and a new one issued in
// @Description	the target segment, firewall rules are materialised from that VLAN's policy profile, hostapd is told
// @Description	the PSK's new VLAN, the ruleset is applied, and an audit entry records the before and after VLAN.
// @Description
// @Description	`classification` is optional: it is derived from the target VLAN when omitted, and must agree with it
// @Description	when supplied. A VLAN that is reserved and not deployed is rejected with 409 rather than surfacing a
// @Description	constraint error.
// @Description
// @Description	Onboarding approval, quarantine release and automatic IDS quarantine all run this same service; they
// @Description	differ only in who is recorded as the classifier.
// @Tags			devices
// @Accept			json
// @Produce		json
// @Param			id		path		string						true	"Device UUID"
// @Param			request	body		dto.ClassifyDeviceRequest	true	"Target VLAN, and optionally the classification"
// @Success		200		{object}	dto.ClassifyResponse		"What the move did: previous VLAN, new lease, rules applied, firewall generation"
// @Failure		400		{object}	dto.ErrorResponse			"classification_mismatch or validation_failed"
// @Failure		401		{object}	dto.ErrorResponse			"unauthenticated"
// @Failure		403		{object}	dto.ErrorResponse			"permission_denied or csrf_token_invalid"
// @Failure		404		{object}	dto.ErrorResponse			"device_not_found or vlan_not_found"
// @Failure		409		{object}	dto.ErrorResponse			"vlan_not_deployed or address_pool_exhausted"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/devices/{id}/classify [post]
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
	return c.JSON(http.StatusOK, dto.NewClassifyResponse(result))
}

// @Summary		List a device's association history
// @Description	Requires `device:read`. 802.11 associations, newest first. An open session has no
// @Description	`disconnected_at`; a closed one carries the 802.11 reason code where the radio reported it.
// @Tags			devices
// @Produce		json
// @Param			id		path		string	true	"Device UUID"
// @Param			limit	query		int		false	"Page size (default 50, max 500)"
// @Param			offset	query		int		false	"Rows to skip (default 0)"
// @Success		200		{object}	dto.ListResponse[dto.DeviceSession]
// @Failure		401		{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403		{object}	dto.ErrorResponse	"permission_denied"
// @Failure		404		{object}	dto.ErrorResponse	"device_not_found"
// @Security		CookieAuth
// @Router			/devices/{id}/sessions [get]
func (h *DeviceHandler) Sessions(c echo.Context) error {
	p := page(c)
	sessions, total, err := h.deps.Device.ListSessions(c.Request().Context(), c.Param("id"), p.Limit, p.Offset)
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewListResponse(dto.NewDeviceSessions(sessions), int(total), p.Limit, p.Offset))
}

// @Summary		Enrol a new device and issue its credential
// @Description	Requires `device:enroll`. **This is how a device joins the appliance.** Because identity is anchored
// @Description	to a per-device PSK, and hostapd refuses to associate a station whose passphrase is not already in
// @Description	`wpa_psk_file`, a device cannot appear on the network and be discovered afterwards — the credential is
// @Description	minted first and the device then arrives holding it.
// @Description
// @Description	The device is created in the **quarantine** segment with no classification, so it appears immediately
// @Description	under GET /onboarding/pending with `awaiting_first_connection: true`. Once it associates, the observer
// @Description	records its MAC, session and lease, `last_seen` starts moving, and the operator places it with
// @Description	POST /onboarding/{id}/approve. The target segment is deliberately **not** an input here.
// @Description
// @Description	`mac` is optional and is only a convenience — it resolves the vendor from the OUI table up front and
// @Description	is rejected if another device already holds it. It is never the device's identity.
// @Description
// @Description	`psk` is optional. Omit it and the appliance generates a key at `device_psk_length` from
// @Description	GET /wifi/settings — 12 lowercase characters by default, drawn from an alphabet with `0`/`O` and
// @Description	`1`/`l`/`I` removed, because someone has to retype it on a phone keyboard with no paste. Supply one
// @Description	for a device whose vendor app will not accept anything else; it must be 8–63 printable ASCII
// @Description	characters, must not begin or end with whitespace, and is refused if it is one of the most commonly
// @Description	used passwords.
// @Description
// @Description	**The response contains a live credential**, shown exactly once and stored nowhere: it reaches no log
// @Description	and no audit entry, only the `wpa_psk_file` the access point reads. Check `credential_sync` — anything
// @Description	other than `applied` means hostapd has not learned the key yet and the device cannot associate with
// @Description	it yet.
// @Tags			devices
// @Accept			json
// @Produce		json
// @Param			request	body		dto.EnrollDeviceRequest	true	"Label, and optionally the MAC printed on the device"
// @Success		201		{object}	dto.CredentialResponse	"The device, and its key shown once"
// @Failure		400		{object}	dto.ErrorResponse	"validation_failed, invalid_mac, invalid_device_passphrase or weak_device_passphrase"
// @Failure		401		{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403		{object}	dto.ErrorResponse	"permission_denied or csrf_token_invalid"
// @Failure		409		{object}	dto.ErrorResponse	"mac_in_use or vlan_not_deployed"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/devices/enroll [post]
func (h *DeviceHandler) Enroll(c echo.Context) error {
	var req dto.EnrollDeviceRequest
	if err := middleware.Bind(c, &req); err != nil {
		return err
	}
	cred, err := h.deps.Device.Enroll(c.Request().Context(), service.EnrollRequest{
		DisplayName: req.DisplayName, MAC: req.MAC,
		VendorName: req.VendorName, ModelName: req.ModelName,
		Notes: req.Notes, PSK: req.PSK,
		NeedsInternetForSetup: req.NeedsInternetForSetup, Actor: actor(c),
	})
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusCreated, dto.NewCredentialResponse(cred))
}

// @Summary		Rotate a device's PSK
// @Description	Requires `device:psk:rotate`. Device identity is anchored to a per-device PSK rather than to a MAC
// @Description	address, because MAC randomisation breaks MAC-anchored identity — rotating this key is therefore how a
// @Description	device's credential is replaced, and the previous one is marked revoked. The device keeps its segment,
// @Description	its history and its rules; only the passphrase changes.
// @Description
// @Description	**This response contains a live credential.** The key is shown exactly once: nothing persists it and
// @Description	it never reaches a log or the audit trail, so it cannot be retrieved again. If it is lost, rotate
// @Description	again. `credential_sync` reports whether the access point has learned it — until it has, the device
// @Description	cannot associate with the new key.
// @Description
// @Description	The body is optional: send none and the appliance generates a typable key at the configured
// @Description	length, exactly as enrolment does. Send `{"psk": "..."}` to set one of your own.
// @Tags			devices
// @Accept			json
// @Produce		json
// @Param			id		path		string					true	"Device UUID"
// @Param			request	body		dto.RotatePSKRequest	false	"Optionally, a key of your own"
// @Success		200		{object}	dto.CredentialResponse	"The new key, shown once"
// @Failure		400		{object}	dto.ErrorResponse		"invalid_device_passphrase or weak_device_passphrase"
// @Failure		401		{object}	dto.ErrorResponse		"unauthenticated"
// @Failure		403		{object}	dto.ErrorResponse		"permission_denied or csrf_token_invalid"
// @Failure		404		{object}	dto.ErrorResponse		"device_not_found"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/devices/{id}/psk/rotate [post]
func (h *DeviceHandler) RotatePSK(c echo.Context) error {
	// The body is optional: no body at all means "generate one for me", which is what the
	// overwhelming majority of rotations are.
	var req dto.RotatePSKRequest
	if c.Request().ContentLength > 0 {
		if err := middleware.Bind(c, &req); err != nil {
			return err
		}
	}
	cred, err := h.deps.Device.RotatePSK(c.Request().Context(), service.RotatePSKRequest{
		DeviceID: c.Param("id"), PSK: req.PSK,
		NeedsInternetForSetup: req.NeedsInternetForSetup, Actor: actor(c),
	})
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewCredentialResponse(cred))
}

// @Summary		Revoke a device's PSK
// @Description	Requires `device:psk:revoke`. The device can no longer associate. Its credential row is retained in
// @Description	the revoked state so the history stays readable, and the device's own PSK reference is cleared.
// @Tags			devices
// @Produce		json
// @Param			id	path		string	true	"Device UUID"
// @Success		200	{object}	dto.MessageResponse
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse	"permission_denied or csrf_token_invalid"
// @Failure		404	{object}	dto.ErrorResponse	"device_not_found"
// @Failure		409	{object}	dto.ErrorResponse	"no_active_psk"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/devices/{id}/psk [delete]
func (h *DeviceHandler) RevokePSK(c echo.Context) error {
	if err := h.deps.Device.RevokePSK(c.Request().Context(), c.Param("id"), actor(c)); err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.OK("PSK revoked. The device can no longer associate."))
}

// @Summary		Reserve a fixed address for a device
// @Description	Requires `device:static_ip:manage`. Creates a DHCP reservation. The address must lie inside the
// @Description	device's current VLAN subnet and must not already be leased or reserved to another device.
// @Description
// @Description	The reservation is intent: dnsmasq hands the address over at the device's next lease, so
// @Description	`ip_address` keeps reporting the address in use and `reserved_ip` reports the one promised. The
// @Description	reconciler shortens the wait by deauthenticating the station once the reservation has reached
// @Description	dnsmasq — the device reassociates within seconds and requests the reserved address — after which
// @Description	`is_static_ip` becomes true. A device that is switched off simply takes it up when it returns.
// @Tags			devices
// @Accept			json
// @Produce		json
// @Param			id		path		string				true	"Device UUID"
// @Param			request	body		dto.StaticIPRequest	true	"The address to reserve"
// @Success		200		{object}	dto.MessageResponse
// @Failure		400		{object}	dto.ErrorResponse	"ip_outside_subnet or validation_failed"
// @Failure		401		{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403		{object}	dto.ErrorResponse	"permission_denied or csrf_token_invalid"
// @Failure		404		{object}	dto.ErrorResponse	"device_not_found"
// @Failure		409		{object}	dto.ErrorResponse	"ip_in_use"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/devices/{id}/static-ip [put]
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

// @Summary		Drop a device's address reservation
// @Description	Requires `device:static_ip:manage`. The device returns to dynamic allocation from its VLAN's pool
// @Description	at its next lease; the address it currently holds is left alone. Reclassifying a device drops its
// @Description	reservation too, since the address belongs to the segment being left.
// @Tags			devices
// @Produce		json
// @Param			id	path	string	true	"Device UUID"
// @Success		204	"Reservation removed"
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse	"permission_denied or csrf_token_invalid"
// @Failure		404	{object}	dto.ErrorResponse	"device_not_found"
// @Failure		409	{object}	dto.ErrorResponse	"no_reservation"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/devices/{id}/static-ip [delete]
func (h *DeviceHandler) ClearStaticIP(c echo.Context) error {
	if err := h.deps.Device.ClearStaticIP(c.Request().Context(), c.Param("id"), actor(c)); err != nil {
		return translate(err)
	}
	return c.NoContent(http.StatusNoContent)
}

// @Summary		Grant a device timed internet access
// @Description	Requires `device:internet_window:grant`. Creates a device-scoped accept rule with an expiry and asks
// @Description	the ipset layer for a matching timeout, so the database holds the intent while the kernel enforces the
// @Description	expiry. Nothing sweeps expired rows: every read path filters on
// @Description	`enabled AND (expires_at IS NULL OR expires_at > now)`.
// @Description
// @Description	Bounded at 24 hours — a "timed" grant longer than a day is a permanent rule in disguise and should be
// @Description	authored as one, so that it shows up in the deviation report. Requires an active lease to attach to.
// @Tags			devices
// @Accept			json
// @Produce		json
// @Param			id		path		string						true	"Device UUID"
// @Param			request	body		dto.InternetWindowRequest	true	"Window length in minutes (1–1440)"
// @Success		201		{object}	dto.FirewallRule			"The rule that was created, with its expiry"
// @Failure		400		{object}	dto.ErrorResponse			"validation_failed"
// @Failure		401		{object}	dto.ErrorResponse			"unauthenticated"
// @Failure		403		{object}	dto.ErrorResponse			"permission_denied or csrf_token_invalid"
// @Failure		404		{object}	dto.ErrorResponse			"device_not_found"
// @Failure		409		{object}	dto.ErrorResponse			"no_active_lease"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/devices/{id}/internet-window [post]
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

// @Summary		End a device's internet window early
// @Description	Requires `device:internet_window:grant`. Disables the window rule and drops the ipset entry rather
// @Description	than waiting for the expiry.
// @Tags			devices
// @Produce		json
// @Param			id	path	string	true	"Device UUID"
// @Success		204	"Window revoked"
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse	"permission_denied or csrf_token_invalid"
// @Failure		404	{object}	dto.ErrorResponse	"device_not_found"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/devices/{id}/internet-window [delete]
func (h *DeviceHandler) RevokeInternetWindow(c echo.Context) error {
	if err := h.deps.Device.RevokeInternetWindow(c.Request().Context(),
		c.Param("id"), actor(c)); err != nil {
		return translate(err)
	}
	return c.NoContent(http.StatusNoContent)
}

// @Summary		List devices awaiting an onboarding decision
// @Description	Requires `onboarding:read`. There is no separate onboarding record: this is a projection over
// @Description	devices, defined as active, undeleted devices in the quarantine VLAN that have never been classified.
// @Description	That last condition is what separates a newly seen device from one the IDS put in quarantine, which
// @Description	appears under GET /quarantine instead.
// @Tags			onboarding
// @Produce		json
// @Param			limit	query		int	false	"Page size (default 50, max 500)"
// @Param			offset	query		int	false	"Rows to skip (default 0)"
// @Success		200		{object}	dto.ListResponse[dto.Device]
// @Failure		401		{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403		{object}	dto.ErrorResponse	"permission_denied"
// @Security		CookieAuth
// @Router			/onboarding/pending [get]
func (h *DeviceHandler) ListPendingOnboarding(c echo.Context) error {
	p := page(c)
	devices, total, err := h.deps.Onboarding.ListPending(c.Request().Context(), p.Limit, p.Offset)
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewListResponse(dto.NewDevices(devices), int(total), p.Limit, p.Offset))
}

// @Summary		Approve a device and place it in a segment
// @Description	Requires `onboarding:decide`. Runs the same reclassification transaction as
// @Description	POST /devices/{id}/classify — the logic is not duplicated — and additionally sets the display name and
// @Description	marks the device approved. `{id}` is the device UUID.
// @Tags			onboarding
// @Accept			json
// @Produce		json
// @Param			id		path		string							true	"Device UUID"
// @Param			request	body		dto.ApproveOnboardingRequest	true	"Target VLAN and the label to give the device"
// @Success		200		{object}	dto.ClassifyResponse
// @Failure		400		{object}	dto.ErrorResponse	"validation_failed"
// @Failure		401		{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403		{object}	dto.ErrorResponse	"permission_denied or csrf_token_invalid"
// @Failure		404		{object}	dto.ErrorResponse	"device_not_found or vlan_not_found"
// @Failure		409		{object}	dto.ErrorResponse	"not_pending_onboarding or vlan_not_deployed"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/onboarding/{id}/approve [post]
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
	return c.JSON(http.StatusOK, dto.NewClassifyResponse(result))
}

// @Summary		Reject a device awaiting onboarding
// @Description	Requires `onboarding:decide`. Marks the device rejected and revokes its PSK, so it can no longer
// @Description	associate and stops reappearing in the pending list. The device row is kept — rejection is recorded in
// @Description	its own field rather than by deactivating the device, which the history view still needs.
// @Tags			onboarding
// @Produce		json
// @Param			id	path		string	true	"Device UUID"
// @Success		200	{object}	dto.MessageResponse
// @Failure		401	{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403	{object}	dto.ErrorResponse	"permission_denied or csrf_token_invalid"
// @Failure		404	{object}	dto.ErrorResponse	"device_not_found"
// @Failure		409	{object}	dto.ErrorResponse	"not_pending_onboarding"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/onboarding/{id}/reject [post]
func (h *DeviceHandler) RejectOnboarding(c echo.Context) error {
	if err := h.deps.Onboarding.Reject(c.Request().Context(), c.Param("id"), actor(c)); err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.OK("Device rejected and its PSK revoked."))
}

// @Summary		List devices in quarantine
// @Description	Requires `quarantine:read`. Everything currently in the quarantine VLAN, whether it arrived there as
// @Description	a new device or was isolated automatically by the IDS. Defined this way deliberately, so it does not
// @Description	accidentally coincide with GET /onboarding/pending.
// @Tags			quarantine
// @Produce		json
// @Param			limit	query		int	false	"Page size (default 50, max 500)"
// @Param			offset	query		int	false	"Rows to skip (default 0)"
// @Success		200		{object}	dto.ListResponse[dto.Device]
// @Failure		401		{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403		{object}	dto.ErrorResponse	"permission_denied"
// @Security		CookieAuth
// @Router			/quarantine [get]
func (h *DeviceHandler) ListQuarantine(c echo.Context) error {
	p := page(c)
	devices, total, err := h.deps.Alert.ListQuarantine(c.Request().Context(), p.Limit, p.Offset)
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewListResponse(dto.NewDevices(devices), int(total), p.Limit, p.Offset))
}

// @Summary		Release a device from quarantine
// @Description	Requires `quarantine:release`. Runs the same reclassification transaction as
// @Description	POST /devices/{id}/classify, recording the release in the audit log. The device must actually be in
// @Description	quarantine.
// @Tags			quarantine
// @Accept			json
// @Produce		json
// @Param			device_id	path		string							true	"Device UUID"
// @Param			request		body		dto.ReleaseQuarantineRequest	true	"Segment to release the device into"
// @Success		200			{object}	dto.ClassifyResponse
// @Failure		400			{object}	dto.ErrorResponse	"validation_failed"
// @Failure		401			{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403			{object}	dto.ErrorResponse	"permission_denied or csrf_token_invalid"
// @Failure		404			{object}	dto.ErrorResponse	"device_not_found or vlan_not_found"
// @Failure		409			{object}	dto.ErrorResponse	"not_in_quarantine or vlan_not_deployed"
// @Security		CookieAuth
// @Security		CSRFToken
// @Router			/quarantine/{device_id}/release [post]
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
	return c.JSON(http.StatusOK, dto.NewClassifyResponse(result))
}

// @Summary		List a device's address history
// @Description	Requires `device:read`. Newest first. Exactly one lease carries `is_current: true` — that is the
// @Description	device's address now. Reclassification closes the old lease and opens a new one, so the segment history
// @Description	is readable here.
// @Tags			devices
// @Produce		json
// @Param			id		path		string	true	"Device UUID"
// @Param			limit	query		int		false	"Page size (default 50, max 500)"
// @Param			offset	query		int		false	"Rows to skip (default 0)"
// @Success		200		{object}	dto.ListResponse[dto.Lease]
// @Failure		401		{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403		{object}	dto.ErrorResponse	"permission_denied"
// @Failure		404		{object}	dto.ErrorResponse	"device_not_found"
// @Security		CookieAuth
// @Router			/devices/{id}/leases [get]
func (h *DeviceHandler) Leases(c echo.Context) error {
	p := page(c)
	leases, total, err := h.deps.Device.ListLeases(c.Request().Context(), c.Param("id"), p.Limit, p.Offset)
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewListResponse(dto.NewLeases(leases), int(total), p.Limit, p.Offset))
}

// @Summary		List a device's fingerprints
// @Description	Requires `device:read`. Passive identification signals — DHCP options 55 and 60, mDNS, SSDP, TLS JA4
// @Description	and HTTP user agent — each with the confidence attached to it. This is what identifies hardware whose
// @Description	MAC address is randomised.
// @Tags			devices
// @Produce		json
// @Param			id		path		string	true	"Device UUID"
// @Param			limit	query		int		false	"Page size (default 50, max 500)"
// @Param			offset	query		int		false	"Rows to skip (default 0)"
// @Success		200		{object}	dto.ListResponse[dto.Fingerprint]
// @Failure		401		{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403		{object}	dto.ErrorResponse	"permission_denied"
// @Failure		404		{object}	dto.ErrorResponse	"device_not_found"
// @Security		CookieAuth
// @Router			/devices/{id}/fingerprints [get]
func (h *DeviceHandler) Fingerprints(c echo.Context) error {
	p := page(c)
	fps, total, err := h.deps.Device.ListFingerprints(c.Request().Context(), c.Param("id"), p.Limit, p.Offset)
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewListResponse(dto.NewFingerprints(fps), int(total), p.Limit, p.Offset))
}

// @Summary		List the domains a device has queried
// @Description	Requires `dns:read` — the permission follows the data returned, not the device the path names.
// @Tags			devices
// @Produce		json
// @Param			id		path		string	true	"Device UUID"
// @Param			limit	query		int		false	"Page size (default 50, max 500)"
// @Param			offset	query		int		false	"Rows to skip (default 0)"
// @Success		200		{object}	dto.ListResponse[dto.DNSDomain]
// @Failure		401		{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403		{object}	dto.ErrorResponse	"permission_denied"
// @Failure		404		{object}	dto.ErrorResponse	"device_not_found"
// @Security		CookieAuth
// @Router			/devices/{id}/domains [get]
func (h *DeviceHandler) Domains(c echo.Context) error {
	p := page(c)
	domains, total, err := h.deps.DNS.ListForDevice(c.Request().Context(), c.Param("id"), p.Limit, p.Offset)
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewListResponse(dto.NewDNSDomains(domains), int(total), p.Limit, p.Offset))
}

// @Summary		List a device's alerts
// @Description	Requires `alert:read` — the permission follows the data returned, not the device the path names.
// @Description	The raw event payload is omitted here; GET /alerts/{id} carries it.
// @Tags			devices
// @Produce		json
// @Param			id		path		string	true	"Device UUID"
// @Param			limit	query		int		false	"Page size (default 50, max 500)"
// @Param			offset	query		int		false	"Rows to skip (default 0)"
// @Success		200		{object}	dto.ListResponse[dto.Alert]
// @Failure		401		{object}	dto.ErrorResponse	"unauthenticated"
// @Failure		403		{object}	dto.ErrorResponse	"permission_denied"
// @Failure		404		{object}	dto.ErrorResponse	"device_not_found"
// @Security		CookieAuth
// @Router			/devices/{id}/alerts [get]
func (h *DeviceHandler) Alerts(c echo.Context) error {
	p := page(c)
	alerts, total, err := h.deps.Alert.ListForDevice(c.Request().Context(), c.Param("id"), p.Limit, p.Offset)
	if err != nil {
		return translate(err)
	}
	return c.JSON(http.StatusOK, dto.NewListResponse(dto.NewAlerts(alerts), int(total), p.Limit, p.Offset))
}
