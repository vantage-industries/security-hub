package dto

import (
	"security-hub/internal/models"
	"security-hub/internal/service"
	"security-hub/internal/system"
)

type Alert struct {
	ID              uint    `json:"id"`
	Timestamp       string  `json:"timestamp"`
	EventType       string  `json:"event_type"`
	Severity        string  `json:"severity"`
	SignatureID     *int    `json:"signature_id"`
	Signature       string  `json:"signature,omitempty"`
	Category        string  `json:"category,omitempty"`
	DeviceID        *string `json:"device_id"`
	DeviceName      string  `json:"device_name,omitempty"`
	SrcIP           string  `json:"src_ip,omitempty"`
	DstIP           string  `json:"dst_ip,omitempty"`
	DstPort         *int    `json:"dst_port"`
	Protocol        string  `json:"protocol,omitempty"`
	Acknowledged    bool    `json:"acknowledged"`
	AcknowledgedAt  *string `json:"acknowledged_at"`
	AcknowledgedBy  *string `json:"acknowledged_by"`
	IsFalsePositive bool    `json:"is_false_positive"`
	AutoQuarantined bool    `json:"auto_quarantined"`
	RawPayload      string  `json:"raw_payload,omitempty"`
}

func NewAlert(a models.Alert, includeRaw bool) Alert {
	alert := Alert{
		ID: a.ID, Timestamp: Timestamp(a.Timestamp), EventType: a.EventType,
		Severity: string(a.Severity), SignatureID: a.SignatureID, Signature: a.Signature,
		Category: a.Category, DeviceID: a.DeviceID,
		SrcIP: a.SrcIP, DstIP: a.DstIP, DstPort: a.DstPort, Protocol: a.Protocol,
		Acknowledged: a.Acknowledged, AcknowledgedAt: TimestampPtr(a.AcknowledgedAt),
		AcknowledgedBy: a.AcknowledgedBy, IsFalsePositive: a.IsFalsePositive,
		AutoQuarantined: a.AutoQuarantined,
	}
	if a.Device != nil {
		alert.DeviceName = a.Device.DisplayName
	}
	if includeRaw {
		alert.RawPayload = a.RawPayload
	}
	return alert
}

func NewAlerts(alerts []models.Alert) []Alert {
	out := make([]Alert, 0, len(alerts))
	for _, a := range alerts {
		out = append(out, NewAlert(a, false))
	}
	return out
}

// DNSDomain is one observed domain, aggregated per device.
type DNSDomain struct {
	ID         uint   `json:"id"`
	DeviceID   string `json:"device_id"`
	Domain     string `json:"domain"`
	QueryCount int    `json:"query_count"`
	FirstSeen  string `json:"first_seen"`
	LastSeen   string `json:"last_seen"`
	IsNew      bool   `json:"is_new"`
	IsTrusted  bool   `json:"is_trusted"`
	IsBlocked  bool   `json:"is_blocked"`
}

func NewDNSDomains(domains []models.DNSDomain) []DNSDomain {
	out := make([]DNSDomain, 0, len(domains))
	for _, d := range domains {
		out = append(out, DNSDomain{
			ID: d.ID, DeviceID: d.DeviceID, Domain: d.Domain, QueryCount: d.QueryCount,
			FirstSeen: Timestamp(d.FirstSeen), LastSeen: Timestamp(d.LastSeen),
			IsNew: d.IsNew, IsTrusted: d.IsTrusted, IsBlocked: d.IsBlocked,
		})
	}
	return out
}

type SystemStatus struct {
	Version       string         `json:"version"`
	UptimeSeconds int64          `json:"uptime_seconds"`
	Database      DatabaseStatus `json:"database"`
	Services      ServicesStatus `json:"services"`
	Counts        Counts         `json:"counts"`
	Firewall      FirewallStatus `json:"firewall"`
	Observation   Observation    `json:"observation"`
	Detection     Detection      `json:"detection"`
	Vulnerability CVEStatus      `json:"vulnerability"`
	Preflight     Preflight      `json:"preflight"`
	Host          HostInfo       `json:"host"`
}

type Detection struct {
	Running        bool    `json:"running"`
	At             *string `json:"at"`
	Error          string  `json:"error,omitempty"`
	EventsRead     int     `json:"events_read"`
	AlertsRecorded int     `json:"alerts_recorded"`
	Duplicates     int     `json:"duplicates"`
	Unattributed   int     `json:"unattributed"`
	Ignored        int     `json:"ignored"`
	Quarantined    int     `json:"quarantined"`

	StatsAvailable  bool   `json:"stats_available"`
	RulesLoaded     int    `json:"rules_loaded"`
	RulesFailed     int    `json:"rules_failed"`
	PacketsCaptured uint64 `json:"packets_captured"`
	PacketsDropped  uint64 `json:"packets_dropped"`
}

func NewDetection(s service.DetectionStatus) Detection {
	out := Detection{
		Running: s.Running, Error: s.Error,
		EventsRead: s.Last.EventsRead, AlertsRecorded: s.Last.AlertsRecorded,
		Duplicates: s.Last.Duplicates, Unattributed: s.Last.Unattributed,
		Ignored: s.Last.Ignored, Quarantined: s.Last.Quarantined,

		StatsAvailable: s.Stats.Available, RulesLoaded: s.Stats.RulesLoaded,
		RulesFailed:     s.Stats.RulesFailed,
		PacketsCaptured: s.Stats.PacketsCaptured, PacketsDropped: s.Stats.PacketsDropped,
	}
	if !s.Last.At.IsZero() {
		at := Timestamp(s.Last.At)
		out.At = &at
	}
	return out
}

type Observation struct {
	Running         bool    `json:"running"`
	At              *string `json:"at"`
	Error           string  `json:"error,omitempty"`
	Stations        int     `json:"stations"`
	Leases          int     `json:"leases"`
	MACsLearned     int     `json:"macs_learned"`
	SessionsOpened  int     `json:"sessions_opened"`
	SessionsClosed  int     `json:"sessions_closed"`
	LeasesRecorded  int     `json:"leases_recorded"`
	UnknownStations int     `json:"unknown_stations"`
	UnknownLeases   int     `json:"unknown_leases"`
}

func NewObservation(s service.ObservationStatus) Observation {
	out := Observation{
		Running: s.Running, Error: s.Error,
		Stations: s.Last.Stations, Leases: s.Last.Leases,
		MACsLearned:    s.Last.MACsLearned,
		SessionsOpened: s.Last.SessionsOpened, SessionsClosed: s.Last.SessionsClosed,
		LeasesRecorded:  s.Last.LeasesRecorded,
		UnknownStations: s.Last.UnknownStations, UnknownLeases: s.Last.UnknownLeases,
	}
	if !s.Last.At.IsZero() {
		at := Timestamp(s.Last.At)
		out.At = &at
	}
	return out
}

type HostInfo struct {
	Version        string  `json:"version"`
	Hostname       string  `json:"hostname"`
	BootedAt       string  `json:"booted_at"` // RFC3339 UTC
	UptimeSeconds  int64   `json:"uptime_seconds"`
	LoadAvg1       float64 `json:"load_avg_1"`
	MemTotalBytes  uint64  `json:"mem_total_bytes"`
	MemFreeBytes   uint64  `json:"mem_free_bytes"` // MemAvailable where the kernel reports it
	DiskTotalBytes uint64  `json:"disk_total_bytes"`
	DiskFreeBytes  uint64  `json:"disk_free_bytes"`
}

type Preflight struct {
	Backend  string           `json:"backend"`
	Ready    bool             `json:"ready"`
	ProbedAt string           `json:"probed_at"` // RFC3339 UTC
	Checks   []PreflightCheck `json:"checks"`
}

type PreflightCheck struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"` // binary|module|path|capability|backend
	OK       bool   `json:"ok"`
	Optional bool   `json:"optional"`
	Detail   string `json:"detail,omitempty"`
}

type DatabaseStatus struct {
	Path      string `json:"path"`
	SizeBytes int64  `json:"size_bytes"`
	OK        bool   `json:"ok"`
}

type ServiceHealth struct {
	Name    string  `json:"name"`
	Running bool    `json:"running"`
	Enabled bool    `json:"enabled"`
	Since   *string `json:"since"`
	Version string  `json:"version,omitempty"`
}

type ServicesStatus struct {
	Suricata          ServiceHealth `json:"suricata"`
	HostapdOK         bool          `json:"hostapd_ok"`
	ConnectedStations int           `json:"connected_stations"`
	DHCPOK            bool          `json:"dhcp_ok"`
	ActiveLeases      int           `json:"active_leases"`
}

type Counts struct {
	Devices              int64 `json:"devices"`
	ActiveDevices        int64 `json:"active_devices"`
	Quarantined          int64 `json:"quarantined"`
	UnacknowledgedAlerts int64 `json:"unacknowledged_alerts"`
	FirewallRules        int64 `json:"firewall_rules"`
}

type FirewallStatus struct {
	LastGeneration int     `json:"last_generation"`
	AppliedAt      *string `json:"applied_at"`
}

func NewSystemStatus(s service.Status) SystemStatus {
	return SystemStatus{
		Version:       s.Version,
		UptimeSeconds: s.UptimeSeconds,
		Database: DatabaseStatus{
			Path: s.Database.Path, SizeBytes: s.Database.SizeBytes, OK: s.Database.OK,
		},
		Services: ServicesStatus{
			Suricata: ServiceHealth{
				Name: s.Services.Suricata.Name, Running: s.Services.Suricata.Running,
				Enabled: s.Services.Suricata.Enabled, Since: TimestampPtr(s.Services.Suricata.Since),
				Version: s.Services.Suricata.Version,
			},
			HostapdOK: s.Services.HostapdOK, ConnectedStations: s.Services.ConnectedStations,
			DHCPOK: s.Services.DHCPOK, ActiveLeases: s.Services.ActiveLeases,
		},
		Counts: Counts{
			Devices: s.Counts.Devices, ActiveDevices: s.Counts.ActiveDevices,
			Quarantined:          s.Counts.Quarantined,
			UnacknowledgedAlerts: s.Counts.UnacknowledgedAlerts,
			FirewallRules:        s.Counts.FirewallRules,
		},
		Firewall: FirewallStatus{
			LastGeneration: s.Firewall.LastGeneration,
			AppliedAt:      TimestampPtr(s.Firewall.AppliedAt),
		},
		Observation:   NewObservation(s.Observation),
		Detection:     NewDetection(s.Detection),
		Vulnerability: NewCVEStatus(s.Vulnerability),
		Preflight:     NewPreflight(s.Preflight),
		Host: HostInfo{
			Version:        s.Host.Version,
			Hostname:       s.Host.Hostname,
			BootedAt:       Timestamp(s.Host.BootedAt),
			UptimeSeconds:  int64(s.Host.Uptime.Seconds()),
			LoadAvg1:       s.Host.LoadAvg1,
			MemTotalBytes:  s.Host.MemTotal,
			MemFreeBytes:   s.Host.MemFree,
			DiskTotalBytes: s.Host.DiskTotal,
			DiskFreeBytes:  s.Host.DiskFree,
		},
	}
}

func NewPreflight(r system.PreflightReport) Preflight {
	out := Preflight{
		Backend:  r.Backend,
		Ready:    r.Ready,
		ProbedAt: Timestamp(r.ProbedAt),
		Checks:   make([]PreflightCheck, 0, len(r.Checks)),
	}
	for _, c := range r.Checks {
		out.Checks = append(out.Checks, PreflightCheck{
			Name: c.Name, Kind: c.Kind, OK: c.OK, Optional: c.Optional, Detail: c.Detail,
		})
	}
	return out
}

type VerifyAuditResponse struct {
	Valid      bool   `json:"valid"`
	BrokenAtID *uint  `json:"broken_at_id,omitempty"`
	Reason     string `json:"reason,omitempty"`
	Checked    int    `json:"checked"`
}

func NewVerifyAudit(v service.VerifyResult) VerifyAuditResponse {
	return VerifyAuditResponse{
		Valid: v.Valid, BrokenAtID: v.BrokenAtID, Reason: v.Reason, Checked: v.Checked,
	}
}

type DisplayControlRequest struct {
	TurnOn bool `json:"turn_on"`
}

type DisplayControlResponse struct {
	TurnOn bool `json:"turn_on"`
}
