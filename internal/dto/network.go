package dto

import (
	"security-hub/internal/models"
	"security-hub/internal/service"
	"security-hub/internal/system"
)

type VLAN struct {
	VID             uint   `json:"vid"`
	Name            string `json:"name"`
	DisplayName     string `json:"display_name"`
	SubnetCIDR      string `json:"subnet_cidr"`
	GatewayIP       string `json:"gateway_ip"`
	DHCPPoolStart   string `json:"dhcp_pool_start,omitempty"`
	DHCPPoolEnd     string `json:"dhcp_pool_end,omitempty"`
	ClientIsolation bool   `json:"client_isolation"`
	PolicyProfileID *uint  `json:"policy_profile_id"`
	PolicyProfile   string `json:"policy_profile,omitempty"`
	IsDeployed      bool   `json:"is_deployed"`
}

func NewVLAN(v models.VLAN) VLAN {
	out := VLAN{
		VID: v.VID, Name: v.Name, DisplayName: v.DisplayName,
		SubnetCIDR: v.SubnetCIDR, GatewayIP: v.GatewayIP,
		DHCPPoolStart: v.DHCPPoolStart, DHCPPoolEnd: v.DHCPPoolEnd,
		ClientIsolation: v.ClientIsolation, PolicyProfileID: v.PolicyProfileID,
		IsDeployed: v.IsDeployed,
	}
	if v.PolicyProfile != nil {
		out.PolicyProfile = v.PolicyProfile.Name
	}
	return out
}

func NewVLANs(vlans []models.VLAN) []VLAN {
	out := make([]VLAN, 0, len(vlans))
	for _, v := range vlans {
		out = append(out, NewVLAN(v))
	}
	return out
}

type UpdateVLANRequest struct {
	DisplayName     *string `json:"display_name" validate:"omitempty,max=64"`
	ClientIsolation *bool   `json:"client_isolation"`
	PolicyProfileID *uint   `json:"policy_profile_id"`
	DetachProfile   bool    `json:"detach_profile"`
}

type PolicyProfile struct {
	ID          uint         `json:"id"`
	Name        string       `json:"name"`
	Description string       `json:"description"`
	IsBuiltin   bool         `json:"is_builtin"`
	Rules       []PolicyRule `json:"rules,omitempty"`
}

type PolicyRule struct {
	ID        uint   `json:"id"`
	Priority  int    `json:"priority"`
	Direction string `json:"direction"`
	DstZone   string `json:"dst_zone,omitempty"`
	Protocol  string `json:"protocol,omitempty"`
	DstPort   *int   `json:"dst_port"`
	DstDomain string `json:"dst_domain,omitempty"`
	Action    string `json:"action"`
	Comment   string `json:"comment,omitempty"`
}

func NewPolicyProfile(p models.PolicyProfile) PolicyProfile {
	out := PolicyProfile{
		ID: p.ID, Name: p.Name, Description: p.Description, IsBuiltin: p.IsBuiltin,
	}
	for _, r := range p.Rules {
		out.Rules = append(out.Rules, NewPolicyRule(r))
	}
	return out
}

func NewPolicyProfiles(profiles []models.PolicyProfile) []PolicyProfile {
	out := make([]PolicyProfile, 0, len(profiles))
	for _, p := range profiles {
		out = append(out, NewPolicyProfile(p))
	}
	return out
}

func NewPolicyRule(r models.PolicyRule) PolicyRule {
	return PolicyRule{
		ID: r.ID, Priority: r.Priority, Direction: string(r.Direction),
		DstZone: r.DstZone, Protocol: r.Protocol, DstPort: r.DstPort,
		DstDomain: r.DstDomain, Action: string(r.Action), Comment: r.Comment,
	}
}

func NewPolicyRules(rules []models.PolicyRule) []PolicyRule {
	out := make([]PolicyRule, 0, len(rules))
	for _, r := range rules {
		out = append(out, NewPolicyRule(r))
	}
	return out
}

type FirewallRule struct {
	ID        uint    `json:"id"`
	Scope     string  `json:"scope"`
	VLANID    *uint   `json:"vlan_id"`
	DeviceID  *string `json:"device_id"`
	Origin    string  `json:"origin"`
	OriginRef *uint   `json:"origin_ref"`
	Priority  int     `json:"priority"`
	Direction string  `json:"direction"`
	Protocol  string  `json:"protocol,omitempty"`
	DstZone   string  `json:"dst_zone,omitempty"`
	DstIP     string  `json:"dst_ip,omitempty"`
	DstPort   *int    `json:"dst_port"`
	DstDomain string  `json:"dst_domain,omitempty"`
	Action    string  `json:"action"`
	ExpiresAt *string `json:"expires_at"`
	Enabled   bool    `json:"enabled"`
	Comment   string  `json:"comment,omitempty"`
	CreatedAt string  `json:"created_at"`
}

func NewFirewallRule(r models.FirewallRule) FirewallRule {
	return FirewallRule{
		ID: r.ID, Scope: string(r.Scope), VLANID: r.VLANID, DeviceID: r.DeviceID,
		Origin: string(r.Origin), OriginRef: r.OriginRef,
		Priority: r.Priority, Direction: string(r.Direction), Protocol: r.Protocol,
		DstZone: r.DstZone, DstIP: r.DstIP, DstPort: r.DstPort, DstDomain: r.DstDomain,
		Action: string(r.Action), ExpiresAt: TimestampPtr(r.ExpiresAt),
		Enabled: r.Enabled, Comment: r.Comment, CreatedAt: Timestamp(r.CreatedAt),
	}
}

func NewFirewallRules(rules []models.FirewallRule) []FirewallRule {
	out := make([]FirewallRule, 0, len(rules))
	for _, r := range rules {
		out = append(out, NewFirewallRule(r))
	}
	return out
}

type CreateFirewallRuleRequest struct {
	Scope     string  `json:"scope" validate:"required,oneof=vlan device"`
	VLANID    *uint   `json:"vlan_id" validate:"omitempty,gte=1,lte=4094"`
	DeviceID  *string `json:"device_id" validate:"omitempty,max=64"`
	Priority  int     `json:"priority" validate:"gte=0,lte=65535"`
	Direction string  `json:"direction" validate:"required,oneof=egress ingress inter_vlan"`
	Protocol  string  `json:"protocol" validate:"omitempty,oneof=tcp udp icmp"`
	DstZone   string  `json:"dst_zone" validate:"omitempty,max=32"`
	DstIP     string  `json:"dst_ip" validate:"omitempty,ip"`
	DstPort   *int    `json:"dst_port" validate:"omitempty,gte=1,lte=65535"`
	DstDomain string  `json:"dst_domain" validate:"omitempty,max=253"`
	Action    string  `json:"action" validate:"required,oneof=accept drop reject"`
	Comment   string  `json:"comment" validate:"omitempty,max=256"`
}

// UpdateFirewallRuleRequest is PATCH /firewall/rules/:id.
type UpdateFirewallRuleRequest struct {
	Priority     *int    `json:"priority" validate:"omitempty,gte=0,lte=65535"`
	Direction    *string `json:"direction" validate:"omitempty,oneof=egress ingress inter_vlan"`
	Protocol     *string `json:"protocol" validate:"omitempty,oneof=tcp udp icmp"`
	DstZone      *string `json:"dst_zone" validate:"omitempty,max=32"`
	DstIP        *string `json:"dst_ip" validate:"omitempty,ip"`
	DstPort      *int    `json:"dst_port" validate:"omitempty,gte=1,lte=65535"`
	DstDomain    *string `json:"dst_domain" validate:"omitempty,max=253"`
	Action       *string `json:"action" validate:"omitempty,oneof=accept drop reject"`
	Enabled      *bool   `json:"enabled"`
	Comment      *string `json:"comment" validate:"omitempty,max=256"`
	ClearDstPort bool    `json:"clear_dst_port"`
	ClearExpiry  bool    `json:"clear_expiry"`
}
type DeviationsResponse struct {
	Added    []FirewallRule `json:"added"`
	Modified []ModifiedRule `json:"modified"`
	Removed  []RemovedRule  `json:"removed"`
	Total    int            `json:"total"`
}

type ModifiedRule struct {
	Rule          FirewallRule `json:"rule"`
	PolicyRule    PolicyRule   `json:"policy_rule"`
	ChangedFields []string     `json:"changed_fields"`
}

type RemovedRule struct {
	PolicyRule PolicyRule `json:"policy_rule"`
	VLANID     uint       `json:"vlan_id"`
}

func NewDeviations(d service.Deviations) DeviationsResponse {
	out := DeviationsResponse{
		Added:    NewFirewallRules(d.Added),
		Modified: make([]ModifiedRule, 0, len(d.Modified)),
		Removed:  make([]RemovedRule, 0, len(d.Removed)),
		Total:    d.Total(),
	}
	for _, m := range d.Modified {
		out.Modified = append(out.Modified, ModifiedRule{
			Rule: NewFirewallRule(m.Rule), PolicyRule: NewPolicyRule(m.PolicyRule),
			ChangedFields: m.ChangedFields,
		})
	}
	for _, r := range d.Removed {
		out.Removed = append(out.Removed, RemovedRule{
			PolicyRule: NewPolicyRule(r.PolicyRule), VLANID: r.VLANID,
		})
	}
	return out
}

// FirewallSync reports what the reconciler managed within a handler's wait window: "applied"
// when convergence completed, "pending" when it is still running, "failed" with the error when
// the attempt broke. GET /firewall/status is the poll target for the last two.
type FirewallSync struct {
	Status            string `json:"status"` // applied|pending|failed
	AppliedGeneration int    `json:"applied_generation"`
	Error             string `json:"error,omitempty"`
}

func NewFirewallSync(s service.SyncOutcome) FirewallSync {
	return FirewallSync{
		Status:            string(s.Status),
		AppliedGeneration: s.AppliedGeneration,
		Error:             s.Error,
	}
}

type ApplyFirewallResponse struct {
	Generation int          `json:"generation"` // the desired generation this apply recorded
	Sync       FirewallSync `json:"sync"`
}
type RollbackRequest struct {
	Generation int `json:"generation" validate:"required,gte=1"`
}

type FirewallStatusResponse struct {
	DesiredGeneration int     `json:"desired_generation"`
	AppliedGeneration int     `json:"applied_generation"`
	InSync            bool    `json:"in_sync"`
	RollbackHold      bool    `json:"rollback_hold"`
	LastAppliedAt     *string `json:"last_applied_at"` // RFC3339 UTC
	LastAttemptAt     *string `json:"last_attempt_at"`
	LastError         string  `json:"last_error,omitempty"`
	LastErrorAt       *string `json:"last_error_at,omitempty"`
}

func NewFirewallStatus(s service.FirewallSyncStatus) FirewallStatusResponse {
	return FirewallStatusResponse{
		DesiredGeneration: s.DesiredGeneration,
		AppliedGeneration: s.AppliedGeneration,
		InSync:            s.InSync,
		RollbackHold:      s.RollbackHold,
		LastAppliedAt:     TimestampPtr(s.LastAppliedAt),
		LastAttemptAt:     TimestampPtr(s.LastAttemptAt),
		LastError:         s.LastError,
		LastErrorAt:       TimestampPtr(s.LastErrorAt),
	}
}

type WiFiSettings struct {
	SSID            string     `json:"ssid"`
	SecurityMode    string     `json:"security_mode"`
	PMFEnabled      bool       `json:"pmf_enabled"`
	PMFRequired     bool       `json:"pmf_required"`
	MinPSKEntropy   int        `json:"min_psk_entropy"`
	DevicePSKLength int        `json:"device_psk_length"`
	Channel         int        `json:"channel"`
	Band            string     `json:"band"`
	UpdatedAt       string     `json:"updated_at"`
	ReadOnlyFields  []string   `json:"read_only_fields"`
	Radio           *WiFiRadio `json:"radio"`
	GuestRadio      *WiFiRadio `json:"guest_radio"`
}

type WiFiRadio struct {
	Interface    string   `json:"interface"`
	ConfigPath   string   `json:"config_path"`
	Readable     bool     `json:"readable"`
	Unreadable   string   `json:"unreadable,omitempty"`
	SSID         string   `json:"ssid"`
	SecurityMode string   `json:"security_mode"`
	PMFEnabled   bool     `json:"pmf_enabled"`
	PMFRequired  bool     `json:"pmf_required"`
	Channel      int      `json:"channel"`
	Band         string   `json:"band"`
	InSync       bool     `json:"in_sync"`
	Divergent    []string `json:"divergent_fields"`
}

func NewWiFiSettings(w models.WiFiSettings) WiFiSettings {
	return WiFiSettings{
		SSID: w.SSID, SecurityMode: w.SecurityMode,
		PMFEnabled: w.PMFEnabled, PMFRequired: w.PMFRequired,
		MinPSKEntropy: w.MinPSKEntropy, DevicePSKLength: w.DevicePSKLength,
		Channel: w.Channel, Band: w.Band,
		UpdatedAt:      Timestamp(w.UpdatedAt),
		ReadOnlyFields: service.RadioReadOnlyFields(),
	}
}

func NewWiFiReport(r service.WiFiReport) WiFiSettings {
	out := NewWiFiSettings(r.Recorded)
	divergent := r.Divergent
	if divergent == nil {
		divergent = []string{}
	}
	out.Radio = newWiFiRadio(r.Radio)
	out.Radio.InSync, out.Radio.Divergent = r.Radio.Readable && len(r.Divergent) == 0, divergent

	out.GuestRadio = newWiFiRadio(r.GuestRadio)
	out.GuestRadio.InSync, out.GuestRadio.Divergent = r.GuestRadio.Readable, []string{}
	return out
}

func newWiFiRadio(r system.RadioSettings) *WiFiRadio {
	return &WiFiRadio{
		Interface: r.Interface, ConfigPath: r.ConfigPath,
		Readable: r.Readable, Unreadable: r.Unreadable,
		SSID: r.SSID, SecurityMode: r.SecurityMode,
		PMFEnabled: r.PMFEnabled, PMFRequired: r.PMFRequired,
		Channel: r.Channel, Band: r.Band,
	}
}

type GuestCredential struct {
	SSID       string `json:"ssid"`
	Passphrase string `json:"passphrase"`
	QRPayload  string `json:"wifi_qr_payload"`
	ConfigPath string `json:"config_path,omitempty"`
}

func NewGuestCredential(c service.GuestCredentialResult) GuestCredential {
	return GuestCredential{
		SSID: c.SSID, Passphrase: c.Passphrase,
		QRPayload: c.QRPayload, ConfigPath: c.ConfigPath,
	}
}

type GuestClient struct {
	MAC        string `json:"mac"`
	IPAddress  string `json:"ip_address"`
	Hostname   string `json:"hostname,omitempty"`
	Vendor     string `json:"vendor,omitempty"`
	Randomized bool   `json:"is_randomized_mac"`
	LeaseStart string `json:"lease_start"`
	LeaseEnd   string `json:"lease_end,omitempty"`
	IsStatic   bool   `json:"is_static"`
}

func NewGuestClient(c service.GuestClient) GuestClient {
	out := GuestClient{
		MAC: models.FormatMAC(c.MAC), IPAddress: c.IPAddress, Hostname: c.Hostname,
		Vendor: c.Vendor, Randomized: c.Randomized, IsStatic: c.IsStatic,
		LeaseStart: Timestamp(c.LeaseStart),
	}
	if !c.LeaseEnd.IsZero() {
		out.LeaseEnd = Timestamp(c.LeaseEnd)
	}
	return out
}

func NewGuestClients(cs []service.GuestClient) []GuestClient {
	out := make([]GuestClient, 0, len(cs))
	for _, c := range cs {
		out = append(out, NewGuestClient(c))
	}
	return out
}

type UpdateWiFiRequest struct {
	SSID            *string `json:"ssid" validate:"omitempty,min=1,max=32"`
	MinPSKEntropy   *int    `json:"min_psk_entropy" validate:"omitempty,gte=8,lte=63"`
	DevicePSKLength *int    `json:"device_psk_length" validate:"omitempty,gte=8,lte=63"`
	SecurityMode    *string `json:"security_mode"`
	PMFEnabled      *bool   `json:"pmf_enabled"`
	PMFRequired     *bool   `json:"pmf_required"`
	Channel         *int    `json:"channel"`
	Band            *string `json:"band"`
}
