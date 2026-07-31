package dto

import (
	"security-hub/internal/models"
	"security-hub/internal/service"
)

// VLAN is a network segment.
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

// UpdateVLANRequest is PATCH /vlans/:vid.
//
// PolicyProfileID is a double pointer in the service layer so that detaching a profile (null) is
// distinguishable from leaving it alone. Here the JSON null does the same job, and the handler
// translates.
type UpdateVLANRequest struct {
	DisplayName     *string `json:"display_name" validate:"omitempty,max=64"`
	ClientIsolation *bool   `json:"client_isolation"`
	PolicyProfileID *uint   `json:"policy_profile_id"`
	// DetachProfile makes "set to null" explicit, since a missing key and an explicit null are
	// indistinguishable once decoded into *uint.
	DetachProfile bool `json:"detach_profile"`
}

// PolicyProfile is a named rule template set.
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

// FirewallRule is an enforced rule.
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

// CreateFirewallRuleRequest is POST /firewall/rules.
//
// Origin is absent by design: the service forces Origin=user. Accepting it would let a request
// launder a hand-written rule into the preset and make it invisible to the deviation report.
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
	Priority  *int    `json:"priority" validate:"omitempty,gte=0,lte=65535"`
	Direction *string `json:"direction" validate:"omitempty,oneof=egress ingress inter_vlan"`
	Protocol  *string `json:"protocol" validate:"omitempty,oneof=tcp udp icmp"`
	DstZone   *string `json:"dst_zone" validate:"omitempty,max=32"`
	DstIP     *string `json:"dst_ip" validate:"omitempty,ip"`
	DstPort   *int    `json:"dst_port" validate:"omitempty,gte=1,lte=65535"`
	DstDomain *string `json:"dst_domain" validate:"omitempty,max=253"`
	Action    *string `json:"action" validate:"omitempty,oneof=accept drop reject"`
	Enabled   *bool   `json:"enabled"`
	Comment   *string `json:"comment" validate:"omitempty,max=256"`
	// ClearDstPort and ClearExpiry make "set to null" explicit for the nullable columns.
	ClearDstPort bool `json:"clear_dst_port"`
	ClearExpiry  bool `json:"clear_expiry"`
}

// DeviationsResponse is GET /firewall/deviations (DECISIONS.md A19).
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

// ApplyFirewallResponse reports the generation that was installed.
type ApplyFirewallResponse struct {
	Generation int `json:"generation"`
}

// RollbackRequest is POST /firewall/rollback (DECISIONS.md A13).
type RollbackRequest struct {
	Generation int `json:"generation" validate:"required,gte=1"`
}

// WiFiSettings is the radio configuration. There is exactly one SSID: SSID-per-VLAN is forbidden
// because it breaks the reclassification flow (CLAUDE.md 1).
type WiFiSettings struct {
	SSID          string `json:"ssid"`
	SecurityMode  string `json:"security_mode"`
	PMFEnabled    bool   `json:"pmf_enabled"`
	PMFRequired   bool   `json:"pmf_required"`
	MinPSKEntropy int    `json:"min_psk_entropy"`
	Channel       int    `json:"channel"`
	Band          string `json:"band"`
	UpdatedAt     string `json:"updated_at"`
}

func NewWiFiSettings(w models.WiFiSettings) WiFiSettings {
	return WiFiSettings{
		SSID: w.SSID, SecurityMode: w.SecurityMode,
		PMFEnabled: w.PMFEnabled, PMFRequired: w.PMFRequired,
		MinPSKEntropy: w.MinPSKEntropy, Channel: w.Channel, Band: w.Band,
		UpdatedAt: Timestamp(w.UpdatedAt),
	}
}

// UpdateWiFiRequest is PATCH /wifi/settings.
type UpdateWiFiRequest struct {
	SSID          *string `json:"ssid" validate:"omitempty,min=1,max=32"`
	SecurityMode  *string `json:"security_mode" validate:"omitempty,oneof=wpa2 wpa3 wpa2_wpa3_mixed"`
	PMFEnabled    *bool   `json:"pmf_enabled"`
	PMFRequired   *bool   `json:"pmf_required"`
	MinPSKEntropy *int    `json:"min_psk_entropy" validate:"omitempty,gte=8,lte=63"`
	Channel       *int    `json:"channel" validate:"omitempty,gte=0,lte=196"`
	Band          *string `json:"band" validate:"omitempty,oneof=2_4 5 dual"`
}
