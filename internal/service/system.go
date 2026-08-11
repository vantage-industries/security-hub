package service

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"gorm.io/gorm"

	"security-hub/internal/auth"
	"security-hub/internal/database"
	"security-hub/internal/models"
	"security-hub/internal/repository"
	"security-hub/internal/system"
)

type SystemService struct {
	deps    Deps
	dbPath  string
	version string
	started time.Time

	observer *DeviceObserver
}

func NewSystemService(deps Deps, dbPath, version string) *SystemService {
	return &SystemService{deps: deps, dbPath: dbPath, version: version, started: nowUTC()}
}

func (s *SystemService) WithObserver(obs *DeviceObserver) *SystemService {
	s.observer = obs
	return s
}

type Status struct {
	Version       string
	UptimeSeconds int64
	Database      DatabaseStatus
	Services      ServicesStatus
	Counts        Counts
	Firewall      FirewallStatus
	Observation   ObservationStatus
	Preflight     system.PreflightReport
	Host          system.HostInfo
}

type ObservationStatus struct {
	Running bool
	Last    Observation
	Error   string
}

type DatabaseStatus struct {
	Path      string
	SizeBytes int64
	OK        bool
}

type ServicesStatus struct {
	Suricata          system.ServiceStatus
	HostapdOK         bool
	ConnectedStations int
	DHCPOK            bool
	ActiveLeases      int
}

type Counts struct {
	Devices              int64
	ActiveDevices        int64
	Quarantined          int64
	UnacknowledgedAlerts int64
	FirewallRules        int64
}

type FirewallStatus struct {
	LastGeneration int
	AppliedAt      *time.Time
}

func (s *SystemService) Status(ctx context.Context) (Status, error) {
	db := s.deps.DB.WithContext(ctx)

	status := Status{
		Version:       s.version,
		UptimeSeconds: int64(nowUTC().Sub(s.started).Seconds()),
		Database: DatabaseStatus{
			Path: s.dbPath,
			OK:   database.Health(ctx, s.deps.DB) == nil,
		},
	}
	if info, err := os.Stat(s.dbPath); err == nil {
		status.Database.SizeBytes = info.Size()
	}

	if suricata, err := s.deps.Suricata.Status(ctx); err == nil {
		status.Services.Suricata = suricata
	}
	if stations, err := s.deps.Hostapd.ConnectedStations(ctx); err == nil {
		status.Services.HostapdOK = true
		status.Services.ConnectedStations = len(stations)
	}
	if leases, err := s.deps.DHCP.ActiveLeases(ctx); err == nil {
		status.Services.DHCPOK = true
		status.Services.ActiveLeases = len(leases)
	}

	db.Model(&models.Device{}).Count(&status.Counts.Devices)
	db.Model(&models.Device{}).Where("is_active = ?", true).Count(&status.Counts.ActiveDevices)
	db.Model(&models.Device{}).Where("vlan_id = ?", models.VLANQuarantine).Count(&status.Counts.Quarantined)
	db.Model(&models.Alert{}).Where("acknowledged = ?", false).Count(&status.Counts.UnacknowledgedAlerts)
	db.Model(&models.FirewallRule{}).Scopes(repository.ActiveFirewallRules(nowUTC())).
		Count(&status.Counts.FirewallRules)

	if gen, err := repository.GetLatestFirewallGeneration(db); err == nil {
		status.Firewall.LastGeneration = gen.Generation
		applied := gen.AppliedAt
		status.Firewall.AppliedAt = &applied
	}

	if s.observer != nil {
		last, obsErr := s.observer.Last()
		status.Observation = ObservationStatus{
			Running: !last.At.IsZero(), Last: last, Error: obsErr,
		}
	}

	if info, err := s.deps.Control.Info(ctx); err == nil {
		status.Host = info
	}

	if report, err := s.deps.Preflight.Preflight(ctx); err == nil {
		status.Preflight = report
	} else {
		status.Preflight = system.PreflightReport{
			Backend: "unknown",
			Checks: []system.PreflightCheck{{
				Name: "preflight", Kind: "backend", OK: false,
				Detail: fmt.Sprintf("probe failed: %v", err),
			}},
		}
		status.Preflight.Finalize(nowUTC())
	}
	status.Preflight.Checks = append(status.Preflight.Checks, s.radioCheck(ctx))
	status.Preflight.Finalize(nowUTC())

	return status, nil
}

func (s *SystemService) radioCheck(ctx context.Context) system.PreflightCheck {
	check := system.PreflightCheck{Name: "hostapd:ssid", Kind: "radio", Optional: true}

	var recorded models.WiFiSettings
	if err := s.deps.DB.WithContext(ctx).First(&recorded, models.WiFiSettingsID).Error; err != nil {
		check.Detail = "no recorded radio settings to compare: " + err.Error()
		return check
	}

	radio, err := s.deps.Hostapd.RadioSettings(ctx)
	switch {
	case err != nil:
		check.Detail = "could not read hostapd's configuration: " + err.Error()
		return check
	case !radio.Readable:
		check.Detail = "hostapd's configuration is unreadable, so a stale SSID cannot be " +
			"detected here: " + radio.Unreadable
		return check
	}

	divergent := RadioDivergence(recorded, radio)
	if len(divergent) == 0 {
		check.OK = true
		check.Detail = "the record agrees with " + radio.ConfigPath
		return check
	}
	check.Detail = fmt.Sprintf(
		"%s declares ssid=%q; the API records %q and enrolment gives that one to installers "+
			"(diverging: %s). This API does not write hostapd's config — correct the record or the "+
			"image, whichever is wrong",
		radio.ConfigPath, radio.SSID, recorded.SSID, strings.Join(divergent, ", "))
	return check
}

func (s *SystemService) FactoryReset(ctx context.Context, actor auth.Actor) error {
	if err := database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		_, err := s.deps.Audit.Append(txCtx, tx, auth.Entry{
			Action: "system.factory_reset", ResourceType: "system", ResourceID: "appliance",
			Result: models.AuditSuccess,
		}.WithActor(actor))
		return err
	}); err != nil {
		return err
	}

	if err := s.deps.Control.FactoryReset(ctx); err != nil {
		return fmt.Errorf("factory reset: %w", err)
	}
	return nil
}

func (s *SystemService) Reboot(ctx context.Context, actor auth.Actor) error {
	if err := database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		_, err := s.deps.Audit.Append(txCtx, tx, auth.Entry{
			Action: "system.reboot", ResourceType: "system", ResourceID: "appliance",
			Result: models.AuditSuccess,
		}.WithActor(actor))
		return err
	}); err != nil {
		return err
	}

	if err := s.deps.Control.Reboot(ctx); err != nil {
		return fmt.Errorf("reboot: %w", err)
	}
	return nil
}

func (s *SystemService) LookupOUI(ctx context.Context, mac string) (vendor string, randomized bool, err error) {
	return s.deps.OUI.Lookup(ctx, mac)
}
