package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"gorm.io/gorm"

	"security-hub/internal/database"
	"security-hub/internal/models"
	"security-hub/internal/repository"
	"security-hub/internal/system"
)

type DeviceObserver struct {
	deps Deps
	cfg  ObserverConfig

	kick chan struct{}
	done chan struct{}

	mu      sync.Mutex
	last    Observation
	lastErr string
	started bool
}

type ObserverConfig struct {
	Interval time.Duration
}

func (c ObserverConfig) withDefaults() ObserverConfig {
	if c.Interval <= 0 {
		c.Interval = 15 * time.Second
	}
	return c
}

type Observation struct {
	At              time.Time
	Stations        int
	Leases          int
	MACsLearned     int
	SessionsOpened  int
	SessionsClosed  int
	LeasesRecorded  int
	UnknownStations int // associated with a keyid no device holds
	UnknownLeases   int // an address handed to a MAC no device knows

	DomainsRecorded          int
	FingerprintsRecorded     int
	UnattributedQueries      int // resolved from an address no current lease claims
	UnattributedFingerprints int // negotiated by a MAC no device knows
}

func NewDeviceObserver(deps Deps, cfg ObserverConfig) *DeviceObserver {
	return &DeviceObserver{
		deps: deps, cfg: cfg.withDefaults(),
		kick: make(chan struct{}, 1),
		done: make(chan struct{}),
	}
}

func (o *DeviceObserver) Start(ctx context.Context) error {
	o.mu.Lock()
	o.started = true
	o.mu.Unlock()

	go o.run(ctx)
	o.Kick()
	return nil
}

func (o *DeviceObserver) Stop(ctx context.Context) error {
	o.mu.Lock()
	started := o.started
	o.mu.Unlock()
	if !started {
		return nil
	}
	select {
	case <-o.done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("observer: did not stop before the deadline: %w", ctx.Err())
	}
}

func (o *DeviceObserver) Kick() {
	select {
	case o.kick <- struct{}{}:
	default:
	}
}

func (o *DeviceObserver) Last() (Observation, string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.last, o.lastErr
}

func (o *DeviceObserver) run(ctx context.Context) {
	defer close(o.done)

	ticker := time.NewTicker(o.cfg.Interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-o.kick:
		case <-ticker.C:
		}

		obs, err := o.ObserveOnce(ctx)

		o.mu.Lock()
		o.last = obs
		o.lastErr = ""
		if err != nil {
			o.lastErr = err.Error()
		}
		o.mu.Unlock()

		if err != nil {
			slog.WarnContext(ctx, "observer: pass incomplete", "error", err)
			continue
		}
		if obs.Changed() {
			slog.InfoContext(ctx, "observer: recorded",
				"stations", obs.Stations, "leases", obs.Leases,
				"macs_learned", obs.MACsLearned,
				"sessions_opened", obs.SessionsOpened, "sessions_closed", obs.SessionsClosed,
				"leases_recorded", obs.LeasesRecorded,
				"unknown_stations", obs.UnknownStations, "unknown_leases", obs.UnknownLeases)
		}
	}
}

func (o Observation) Changed() bool {
	return o.MACsLearned+o.SessionsOpened+o.SessionsClosed+o.LeasesRecorded > 0
}

func (o *DeviceObserver) ObserveOnce(ctx context.Context) (Observation, error) {
	obs := Observation{At: nowUTC()}
	var problems []error

	stations, stationErr := o.deps.Hostapd.ConnectedStations(ctx)
	if stationErr != nil {
		problems = append(problems, fmt.Errorf("read associated stations: %w", stationErr))
	}
	obs.Stations = len(stations)

	leases, leaseErr := o.deps.DHCP.ActiveLeases(ctx)
	if leaseErr != nil {
		problems = append(problems, fmt.Errorf("read active leases: %w", leaseErr))
	}
	obs.Leases = len(leases)
	vendors := o.resolveVendors(ctx, stations)

	err := database.Tx(ctx, o.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		seen, err := o.recordStations(txCtx, tx, stations, vendors, &obs)
		if err != nil {
			return err
		}
		if stationErr == nil {
			if err := o.closeVanishedSessions(tx, seen, &obs); err != nil {
				return err
			}
		}
		return o.recordLeases(txCtx, tx, leases, &obs)
	})
	if err != nil {
		problems = append(problems, err)
	}

	// Separate transaction, deliberately. What a device resolved is evidence, not device state,
	// and a malformed log line must not roll back the sessions and leases recorded above.
	if err := o.recordResolverObservations(ctx, &obs); err != nil {
		o.logResolverProblem(ctx, err)
	}
	if err := o.recordTrafficFingerprints(ctx, &obs); err != nil {
		o.logTelemetryProblem(ctx, err)
	}
	if err := o.recordDiscoveryFingerprints(ctx, &obs); err != nil {
		o.logTelemetryProblem(ctx, err)
	}
	return obs, errors.Join(problems...)
}

type macKey struct {
	deviceID string
	mac      string
}

func (o *DeviceObserver) resolveVendors(ctx context.Context, stations []system.Station) map[string]string {
	vendors := make(map[string]string, len(stations))
	for _, st := range stations {
		if st.MAC == "" || models.IsLocallyAdministered(st.MAC) {
			continue // a randomised address has no vendor to find
		}
		if vendor, _, err := o.deps.OUI.Lookup(ctx, st.MAC); err == nil && vendor != "" {
			vendors[st.MAC] = vendor
		}
	}
	return vendors
}

func (o *DeviceObserver) recordStations(
	ctx context.Context, tx *gorm.DB,
	stations []system.Station, vendors map[string]string, obs *Observation,
) (map[macKey]struct{}, error) {
	seen := make(map[macKey]struct{}, len(stations))

	for _, st := range stations {
		if st.PSKID == "" {
			obs.UnknownStations++
			continue
		}
		device, err := repository.GetDeviceByPSKID(tx, st.PSKID)
		if errors.Is(err, repository.ErrNotFound) {
			obs.UnknownStations++
			slog.WarnContext(ctx, "observer: associated station holds an unknown credential",
				"psk_id", st.PSKID, "mac", models.FormatMAC(st.MAC), "vlan_id", st.VLANID)
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("resolve station credential: %w", err)
		}

		if st.MAC != "" {
			if err := o.learnMAC(tx, device, st, vendors[st.MAC], obs); err != nil {
				return nil, err
			}
			seen[macKey{device.ID, st.MAC}] = struct{}{}
			if err := o.openSession(tx, device, st, obs); err != nil {
				return nil, err
			}
		}

		at := st.LastActivity
		if at.IsZero() {
			at = obs.At
		}
		if err := repository.TouchDeviceLastSeen(tx, device.ID, at); err != nil {
			return nil, fmt.Errorf("touch device last seen: %w", err)
		}
		if vendor := vendors[st.MAC]; vendor != "" {
			if err := repository.SetDeviceVendor(tx, device.ID, vendor); err != nil {
				return nil, fmt.Errorf("set device vendor: %w", err)
			}
		}
	}
	return seen, nil
}

func (o *DeviceObserver) learnMAC(
	tx *gorm.DB, device models.Device, st system.Station, vendor string, obs *Observation,
) error {
	existing, err := repository.FindDeviceMAC(tx, st.MAC)
	switch {
	case err == nil && existing.DeviceID == device.ID:
		if vendor != "" && existing.OUIVendor == "" {
			if err := repository.FillDeviceMACVendor(tx, existing.ID, vendor); err != nil {
				return fmt.Errorf("fill mac vendor: %w", err)
			}
		}
		return repository.TouchDeviceMAC(tx, existing.ID, obs.At)
	case err == nil:
		slog.Warn("observer: mac address moved to another device identity",
			"mac", models.FormatMAC(st.MAC), "from_device", existing.DeviceID, "to_device", device.ID)
		return repository.MoveDeviceMAC(tx, existing.ID, device.ID, obs.At)
	case !errors.Is(err, repository.ErrNotFound):
		return fmt.Errorf("look up mac: %w", err)
	}

	first := st.ConnectedAt
	if first.IsZero() {
		first = obs.At
	}
	row := models.DeviceMAC{
		DeviceID: device.ID, MAC: st.MAC,
		IsRandomized: models.IsLocallyAdministered(st.MAC),
		OUIVendor:    vendor,
		FirstSeen:    first, LastSeen: &obs.At,
	}
	if err := repository.CreateDeviceMAC(tx, &row); err != nil {
		return fmt.Errorf("record mac: %w", err)
	}
	obs.MACsLearned++
	return nil
}

func (o *DeviceObserver) openSession(
	tx *gorm.DB, device models.Device, st system.Station, obs *Observation,
) error {
	connectedAt := st.ConnectedAt
	if connectedAt.IsZero() {
		connectedAt = obs.At
	}
	vid := device.VLANID
	if st.VLANID != 0 && st.VLANID != device.VLANID {
		slog.Warn("observer: the radio has a station in a different segment than the database",
			"device_id", device.ID, "station_vlan", st.VLANID, "device_vlan", device.VLANID)
	}

	switch open, err := repository.OpenDeviceSession(tx, device.ID, st.MAC); {
	case err == nil:
		if open.VLANID == vid {
			return nil // the same association, still up
		}
		if err := repository.CloseDeviceSession(tx, open.ID, connectedAt); err != nil {
			return fmt.Errorf("close superseded session: %w", err)
		}
		obs.SessionsClosed++
	case !errors.Is(err, repository.ErrNotFound):
		return fmt.Errorf("look up open session: %w", err)
	}

	session := models.DeviceSession{
		DeviceID: device.ID, MAC: st.MAC, VLANID: vid, ConnectedAt: connectedAt,
	}
	if err := repository.CreateDeviceSession(tx, &session); err != nil {
		return fmt.Errorf("open session: %w", err)
	}
	obs.SessionsOpened++
	return nil
}

func (o *DeviceObserver) closeVanishedSessions(
	tx *gorm.DB, seen map[macKey]struct{}, obs *Observation,
) error {
	open, err := repository.ListOpenSessions(tx)
	if err != nil {
		return fmt.Errorf("list open sessions: %w", err)
	}
	for _, session := range open {
		if _, still := seen[macKey{session.DeviceID, session.MAC}]; still {
			continue
		}
		if err := repository.CloseDeviceSession(tx, session.ID, obs.At); err != nil {
			return fmt.Errorf("close session %d: %w", session.ID, err)
		}
		obs.SessionsClosed++
	}
	return nil
}

func (o *DeviceObserver) recordLeases(
	ctx context.Context, tx *gorm.DB, leases []system.Lease, obs *Observation,
) error {
	for _, lease := range leases {
		if lease.MAC == "" || lease.IPAddress == "" {
			continue
		}
		device, err := repository.DeviceForMAC(tx, lease.MAC)
		if errors.Is(err, repository.ErrNotFound) {
			obs.UnknownLeases++
			continue
		}
		if err != nil {
			return fmt.Errorf("resolve lease owner: %w", err)
		}

		if lease.VLANID != 0 && lease.VLANID != device.VLANID {
			slog.DebugContext(ctx, "observer: ignoring a lease from a segment the device has left",
				"device_id", device.ID, "lease_vlan", lease.VLANID, "device_vlan", device.VLANID,
				"address", lease.IPAddress)
			continue
		}

		ends := lease.Ends
		var endsPtr *time.Time
		if !ends.IsZero() {
			endsPtr = &ends
		}

		reserved := device.ReservedIP != nil && *device.ReservedIP == lease.IPAddress

		current, err := repository.GetCurrentDeviceLease(tx, device.ID)
		switch {
		case errors.Is(err, repository.ErrNotFound):
		case err != nil:
			return fmt.Errorf("load current lease: %w", err)
		case current.IPAddress == lease.IPAddress && current.VLANID == device.VLANID:
			if err := repository.RefreshLease(tx, current.ID, lease.MAC, endsPtr); err != nil {
				return fmt.Errorf("refresh lease: %w", err)
			}
			if current.IsStatic != reserved {
				if err := repository.MarkLeaseStatic(tx, current.ID, reserved); err != nil {
					return fmt.Errorf("mark lease static: %w", err)
				}
			}
			continue
		default:
			if device.ReservedIP != nil && !reserved {
				slog.InfoContext(ctx, "observer: device still holds its old address; "+
					"the reservation applies at its next lease",
					"device_id", device.ID, "reserved", *device.ReservedIP,
					"observed", lease.IPAddress)
			}
			if err := repository.CloseCurrentLease(tx, device.ID); err != nil {
				return fmt.Errorf("close superseded lease: %w", err)
			}
		}

		starts := lease.Starts
		if starts.IsZero() {
			starts = obs.At
		}
		row := models.IPLease{
			DeviceID: device.ID, MAC: lease.MAC, IPAddress: lease.IPAddress,
			VLANID:    device.VLANID,
			IsStatic:  reserved,
			IsCurrent: true, LeaseStart: starts, LeaseEnd: endsPtr,
		}
		if err := repository.CreateLease(tx, &row); err != nil {
			return fmt.Errorf("record lease: %w", err)
		}
		obs.LeasesRecorded++

		if err := repository.TouchDeviceLastSeen(tx, device.ID, starts); err != nil {
			return fmt.Errorf("touch device last seen: %w", err)
		}
	}
	return nil
}
