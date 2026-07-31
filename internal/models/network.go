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

// FirewallRule is a rule actually enforced. The database holds intent; nftables is rendered from
// it and applied atomically, never the reverse (CLAUDE.md 1).
//
// Invariant, enforced in the service layer: Scope=vlan implies VLANID != nil, Scope=device
// implies DeviceID != nil. SQLite's limited ALTER TABLE support and GORM AutoMigrate's lack of
// CHECK support make this awkward in the schema today.
// TODO(migrations): promote to a CHECK constraint with versioned migrations.
type FirewallRule struct {
	ID       uint      `gorm:"primaryKey"`
	Scope    RuleScope `gorm:"not null;index"`
	VLANID   *uint     `gorm:"index"`
	DeviceID *string   `gorm:"index"`

	// Origin makes deviation from the preset visible in the UI and lets automatic rules expire
	// (CLAUDE.md 1). OriginRef points at the PolicyRule this was materialised from when
	// Origin=profile, which is what makes the field-by-field deviation diff possible
	// (DECISIONS.md A19).
	Origin    RuleOrigin `gorm:"not null;index"`
	OriginRef *uint

	Priority  int       `gorm:"not null"`
	Direction Direction `gorm:"not null"`
	Protocol  string

	// DstZone mirrors PolicyRule.DstZone and is carried through materialisation. Without it
	// DstZone=internet would have to collapse into a DstIP string, which is lossy, and DstIP=""
	// would be ambiguous with "any" (DECISIONS.md A21).
	DstZone   string
	DstIP     string // resolved or explicitly configured address
	DstPort   *int
	DstDomain string

	Action RuleAction `gorm:"not null"`

	// ExpiresAt ultimately maps onto an ipset with a native timeout: the database holds intent,
	// the kernel enforces expiry. Nothing deletes expired rows, so every read path must apply the
	// canonical active predicate — see repository.ActiveFirewallRules (DECISIONS.md A20).
	ExpiresAt *time.Time `gorm:"index:idx_fw_active"`
	Enabled   bool       `gorm:"not null;default:true;index:idx_fw_active"`

	Comment   string
	CreatedAt time.Time
	// UpdatedAt is not in CLAUDE.md 5.2, but PATCH /firewall/rules/:id exists and
	// firewall.rule_update is audited, so the row needs somewhere to record it
	// (DECISIONS.md A18).
	UpdatedAt time.Time
}

func (r FirewallRule) IsActiveAt(t time.Time) bool {
	return r.Enabled && (r.ExpiresAt == nil || r.ExpiresAt.After(t))
}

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

	MinPSKEntropy int `gorm:"not null;default:20"`
	Channel       int
	Band          string // 2_4|5|dual

	UpdatedAt time.Time
}

func (WiFiSettings) TableName() string { return "wifi_settings" }

const WiFiSettingsID uint = 1
