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
