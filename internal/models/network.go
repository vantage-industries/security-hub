package models

import "time"

type VLAN struct {
	VID         uint   `gorm:"primaryKey;column:vid"`
	Name        string `gorm:"uniqueIndex;not null"`
	DisplayName string `gorm:"not null"`

	SubnetCIDR    string `gorm:"not null;column:subnet_cidr"`
	GatewayIP     string `gorm:"not null"`
	DHCPPoolStart string
	DHCPPoolEnd   string

	// InterfaceName is the kernel interface carrying this segment — a bridge for a tagged
	// VLAN, a raw radio for guest. The renderer matches on it rather than on SubnetCIDR: a
	// device can configure an address from another segment, but it cannot arrive on another
	// interface, so `iifname` is the match an attacker cannot forge.
	InterfaceName string

	// IDSInspected sends this segment's forward traffic through the IDS queue. Absent from the
	// rendered ruleset, the IDS sees nothing while every filter chain still reads as correct.
	IDSInspected bool `gorm:"column:ids_inspected;not null;default:false"`

	ClientIsolation bool `gorm:"not null;default:true"`

	PolicyProfileID *uint
	PolicyProfile   *PolicyProfile
	IsDeployed      bool `gorm:"not null;default:false"`
}

type PolicyProfile struct {
	ID          uint   `gorm:"primaryKey"`
	Name        string `gorm:"uniqueIndex;not null"`
	Description string

	IsBuiltin bool         `gorm:"not null;default:false"`
	Rules     []PolicyRule `gorm:"foreignKey:ProfileID;constraint:OnDelete:CASCADE"`
}

type PolicyRule struct {
	ID        uint `gorm:"primaryKey"`
	ProfileID uint `gorm:"not null;index"`

	Priority  int       `gorm:"not null"`
	Direction Direction `gorm:"not null"`

	DstZone   string
	Protocol  string // tcp|udp|icmp|"" (any)
	DstPort   *int
	DstDomain string

	Action  RuleAction `gorm:"not null"`
	Comment string
}

// TODO(migrations): promote to a CHECK constraint with versioned migrations.
type FirewallRule struct {
	ID        uint       `gorm:"primaryKey"`
	Scope     RuleScope  `gorm:"not null;index"`
	VLANID    *uint      `gorm:"index"`
	DeviceID  *string    `gorm:"index"`
	Origin    RuleOrigin `gorm:"not null;index"`
	OriginRef *uint

	Priority  int       `gorm:"not null"`
	Direction Direction `gorm:"not null"`
	Protocol  string
	DstZone   string
	DstIP     string
	DstPort   *int
	DstDomain string

	Action    RuleAction `gorm:"not null"`
	ExpiresAt *time.Time `gorm:"index:idx_fw_active"`
	Enabled   bool       `gorm:"not null;default:true;index:idx_fw_active"`

	Comment   string
	CreatedAt time.Time
	UpdatedAt time.Time
}

func (r FirewallRule) IsActiveAt(t time.Time) bool {
	return r.Enabled && (r.ExpiresAt == nil || r.ExpiresAt.After(t))
}

// FirewallState is the singleton (ID = FirewallStateID) convergence record: how far ahead the
// database's desired state is of what the system layer has applied. "Firewall" names the API
// surface (GET /firewall/status); the generation covers hostapd convergence too, since both
// artifacts are rendered from the same database truth in one reconcile pass.
type FirewallState struct {
	ID                uint `gorm:"primaryKey"` // always FirewallStateID
	DesiredGeneration int  `gorm:"not null;default:0"`
	AppliedGeneration int  `gorm:"not null;default:0"`
	// RollbackHold suspends automatic convergence after POST /firewall/rollback: the operator
	// deliberately pinned the kernel to an old generation, and the reconciler must not "heal"
	// that decision away on the next tick. Any new intent (BumpDesiredFirewallGeneration)
	// clears it.
	RollbackHold  bool `gorm:"not null;default:false"`
	LastAppliedAt *time.Time
	LastAttemptAt *time.Time
	LastError     string // empty when the last attempt succeeded
	LastErrorAt   *time.Time
	UpdatedAt     time.Time
}

const FirewallStateID uint = 1

func (s FirewallState) InSync() bool { return s.AppliedGeneration >= s.DesiredGeneration }

type FirewallGeneration struct {
	ID              uint      `gorm:"primaryKey"`
	Generation      int       `gorm:"uniqueIndex;not null"`
	AppliedAt       time.Time `gorm:"not null;index:idx_fwgen_applied,sort:desc"`
	AppliedBy       *string   // User.ID; null when applied by the system
	RuleCount       int
	Checksum        string
	RenderedRuleset string `gorm:"type:text"`
}

type WiFiSettings struct {
	ID           uint   `gorm:"primaryKey"`
	SSID         string `gorm:"not null"`
	SecurityMode string `gorm:"not null"` // wpa2|wpa3|wpa2_wpa3_mixed

	PMFEnabled  bool `gorm:"not null;default:true"` // 802.11w
	PMFRequired bool `gorm:"not null;default:false"`

	MinPSKEntropy   int `gorm:"not null;default:20"`
	DevicePSKLength int `gorm:"not null;default:12"`

	Channel int
	Band    string // 2_4|5|dual

	UpdatedAt time.Time
}

func (WiFiSettings) TableName() string { return "wifi_settings" }

const WiFiSettingsID uint = 1
