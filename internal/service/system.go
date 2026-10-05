package service

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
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
	ids      *IDSObserver
	cve      *VulnerabilityService
	sweep    *CVEScanner

	displayMu     sync.RWMutex
	displayTurnOn bool
}

func NewSystemService(deps Deps, dbPath, version string) *SystemService {
	return &SystemService{
		deps:          deps,
		dbPath:        dbPath,
		version:       version,
		started:       nowUTC(),
		displayTurnOn: true,
	}
}

func (s *SystemService) WithObserver(obs *DeviceObserver) *SystemService {
	s.observer = obs
	return s
}

func (s *SystemService) WithIDSObserver(ids *IDSObserver) *SystemService {
	s.ids = ids
	return s
}

func (s *SystemService) WithVulnerability(cve *VulnerabilityService, sweep *CVEScanner) *SystemService {
	s.cve, s.sweep = cve, sweep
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
	Detection     DetectionStatus
	Vulnerability CatalogStatus
	Preflight     system.PreflightReport
	Host          system.HostInfo
}

type ObservationStatus struct {
	Running bool
	Last    Observation
	Error   string
}

type DetectionStatus struct {
	Running bool
	Last    Ingestion
	Error   string
	Stats   system.IDSStats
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

	if s.ids != nil {
		last, idsErr := s.ids.Last()
		status.Detection = DetectionStatus{
			Running: !last.At.IsZero(), Last: last, Error: idsErr,
		}
	}
	if stats, err := s.deps.Suricata.Stats(ctx); err == nil {
		status.Detection.Stats = stats
	}

	if s.cve != nil {
		if catalog, err := s.cve.Status(ctx); err == nil {
			status.Vulnerability = catalog
		}
	}
	if s.sweep != nil {
		status.Vulnerability.Sweep = s.sweep.Status()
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
	status.Preflight.Checks = append(status.Preflight.Checks,
		s.radioCheck(ctx),
		idsRulesCheck(status.Services.Suricata, status.Detection.Stats),
		idsTrafficCheck(status.Services.Suricata, status.Detection.Stats),
		cveCatalogCheck(status.Vulnerability, status.Counts.ActiveDevices))
	status.Preflight.Finalize(nowUTC())

	return status, nil
}

func idsRulesCheck(service system.ServiceStatus, stats system.IDSStats) system.PreflightCheck {
	check := system.PreflightCheck{Name: "suricata:rules", Kind: "ids", Optional: true}

	switch {
	case !service.Running:
		check.Detail = "suricata is not running, so no traffic is being inspected"
	case !stats.Available:
		check.Detail = "suricata is running, but its log carries no stats record — whether it has " +
			"a ruleset cannot be established here"
	case stats.RulesLoaded == 0:
		check.Detail = "suricata is running with 0 rules loaded: every inspected segment is being " +
			"inspected against nothing, and the alert surface will stay empty however the network behaves"
	default:
		check.OK = true
		check.Detail = fmt.Sprintf("%d rules loaded", stats.RulesLoaded)
		if stats.RulesFailed > 0 {
			check.Detail += fmt.Sprintf(", %d failed to load", stats.RulesFailed)
		}
	}
	return check
}

func idsTrafficCheck(service system.ServiceStatus, stats system.IDSStats) system.PreflightCheck {
	check := system.PreflightCheck{Name: "suricata:traffic", Kind: "ids", Optional: true}

	switch {
	case !service.Running || !stats.Available:
		check.Detail = "no engine statistics to read packet counts from"
	case stats.PacketsCaptured == 0:
		check.Detail = "the engine has decoded 0 packets: nothing is reaching the netfilter queue, " +
			"so no rule can fire however many are loaded. Check that the rendered ruleset carries " +
			"its `queue flags bypass` rules and that an inspected segment has a device on it"
	default:
		check.OK = true
		check.Detail = fmt.Sprintf("%d packets decoded, %d dropped",
			stats.PacketsCaptured, stats.PacketsDropped)
	}
	return check
}

func cveCatalogCheck(status CatalogStatus, activeDevices int64) system.PreflightCheck {
	check := system.PreflightCheck{Name: "cve:catalog", Kind: "cve", Optional: true}

	configured := status.Enabled && status.Catalog.Source != "" &&
		models.CatalogSource(status.Catalog.Source) != models.SourceNone

	switch {
	case !configured:
		check.Detail = "no vulnerability catalogue is configured (cve.enabled is false or " +
			"cve.source is \"none\"): no device has been checked, and an empty findings list is " +
			"the absence of a catalogue rather than the absence of vulnerabilities"
	case !status.Catalog.Reachable && status.Catalog.LastQueryAt.IsZero():
		check.Detail = fmt.Sprintf("%s is configured but has not been queried yet",
			status.Catalog.Endpoint)
	case !status.Catalog.Reachable:
		check.Detail = fmt.Sprintf("the last query to %s failed: %s. Findings on file are as old "+
			"as the last successful check", status.Catalog.Endpoint, status.Catalog.LastError)
	case status.Totals.DevicesKnown == 0 && activeDevices > 0:
		check.Detail = fmt.Sprintf("%s answered, but none of the %d active devices has a "+
			"successful check on file yet", status.Catalog.Endpoint, activeDevices)
	default:
		check.OK = true
		check.Detail = fmt.Sprintf("%d of %d active devices checked against %s; %d open findings, "+
			"%d critical", status.Totals.DevicesKnown, activeDevices, status.Catalog.Source,
			status.Totals.Findings, status.Totals.Critical)
		if status.Totals.ScanErrors > 0 {
			check.Detail += fmt.Sprintf(", %d device(s) whose last check failed",
				status.Totals.ScanErrors)
		}
	}
	return check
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

func (s *SystemService) GetDisplay(ctx context.Context) bool {
	s.displayMu.RLock()
	defer s.displayMu.RUnlock()
	return s.displayTurnOn
}

func (s *SystemService) SetDisplay(ctx context.Context, turnOn bool) error {
	s.displayMu.Lock()
	s.displayTurnOn = turnOn
	s.displayMu.Unlock()

	go notifyDisplayDaemon(turnOn)
	return nil
}

func (s *SystemService) GetDisplayInfo(ctx context.Context) (int64, string, bool, error) {
	var count int64
	_ = s.deps.DB.WithContext(ctx).Model(&models.Device{}).Where("is_active = ?", true).Count(&count).Error

	turnOn := s.GetDisplay(ctx)
	ip := detectOutboundOrGatewayIP()
	return count, ip, turnOn, nil
}

func notifyDisplayDaemon(turnOn bool) {
	sockPath := "/run/securityhub-display.sock"
	if _, err := os.Stat(sockPath); os.IsNotExist(err) {
		sockPath = filepath.Join(os.TempDir(), "securityhub-display.sock")
	}
	conn, err := net.DialTimeout("unix", sockPath, 300*time.Millisecond)
	if err != nil {
		return
	}
	defer conn.Close()

	cmd := "OFF\n"
	if turnOn {
		cmd = "ON\n"
	}
	_, _ = conn.Write([]byte(cmd))
}

func detectOutboundOrGatewayIP() string {
	conn, err := net.DialTimeout("udp", "8.8.8.8:80", 200*time.Millisecond)
	if err == nil {
		defer conn.Close()
		localAddr := conn.LocalAddr().(*net.UDPAddr)
		return localAddr.IP.String()
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		return "192.168.10.1"
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip != nil && !ip.IsLoopback() && ip.To4() != nil {
				return ip.String()
			}
		}
	}
	return "192.168.10.1"
}
