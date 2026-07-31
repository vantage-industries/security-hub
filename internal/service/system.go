package service

import (
	"context"
	"fmt"
	"os"
	"time"

	"gorm.io/gorm"

	"security-hub/internal/auth"
	"security-hub/internal/database"
	"security-hub/internal/models"
	"security-hub/internal/repository"
	"security-hub/internal/system"
)

// SystemService reports appliance health and performs the two whole-appliance operations
// (DECISIONS.md A24).
type SystemService struct {
	deps    Deps
	dbPath  string
	version string
	started time.Time
}

// started is captured at construction rather than read from the OS, so uptime reports how long
// this process has been serving — which is what a caller checking whether the API restarted wants
// to know, not how long the box has been powered on.
func NewSystemService(deps Deps, dbPath, version string) *SystemService {
	return &SystemService{deps: deps, dbPath: dbPath, version: version, started: nowUTC()}
}

// Status aggregates the mock system layer and the database into GET /system/status
// (DECISIONS.md A37).
//
// A degraded subsystem is reported, not returned as an error: a status endpoint that fails when
// something is wrong is useless precisely when it is needed. Each service's health is a field.
type Status struct {
	Version       string
	UptimeSeconds int64
	Database      DatabaseStatus
	Services      ServicesStatus
	Counts        Counts
	Firewall      FirewallStatus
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

	return status, nil
}

// FactoryReset wipes the appliance back to first-run state.
//
// The audit entry is written *before* the reset is performed, and deliberately so: the reset
// destroys the audit log along with everything else, so an entry written afterwards would either
// vanish or become the genesis record of a fresh chain with no explanation of what happened. The
// surviving trail is on the operator's side — the response and the system console — but the entry
// still has to exist in the pre-reset chain for the record to be complete up to the moment of
// destruction.
//
// Per CLAUDE.md 14 the mock never invokes a real system command.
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

// Reboot restarts the appliance. The audit entry is committed first for the same reason as
// FactoryReset: once the process is gone there is nothing left to write with.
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

// LookupOUI backs GET /oui/lookup (CLAUDE.md 13.12).
func (s *SystemService) LookupOUI(ctx context.Context, mac string) (vendor string, randomized bool, err error) {
	return s.deps.OUI.Lookup(ctx, mac)
}
