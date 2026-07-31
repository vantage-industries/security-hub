package dto

import (
	"security-hub/internal/models"
	"security-hub/internal/service"
)

// Alert is one detection event.
//
// RawPayload is deliberately omitted from list responses: it is the unparsed EVE JSON, it can be
// large, and nothing in the UI renders it. GET /alerts/:id includes it for the detail view.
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

// SystemStatus is GET /system/status (DECISIONS.md A37).
//
// A degraded subsystem is reported as a field rather than an error: a status endpoint that fails
// when something is wrong is useless exactly when it is needed.
type SystemStatus struct {
	Version       string         `json:"version"`
	UptimeSeconds int64          `json:"uptime_seconds"`
	Database      DatabaseStatus `json:"database"`
	Services      ServicesStatus `json:"services"`
	Counts        Counts         `json:"counts"`
	Firewall      FirewallStatus `json:"firewall"`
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
	}
}

// VerifyAuditResponse is GET /audit/verify (CLAUDE.md 13.9).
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
