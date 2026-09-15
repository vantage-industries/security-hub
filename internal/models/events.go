package models

import "time"

const (
	EventAlert        = "alert"
	EventAnomaly      = "anomaly"
	EventScan         = "scan"
	EventDNSNewDomain = "dns_new_domain"
)

type Alert struct {
	ID        uint      `gorm:"primaryKey"`
	Timestamp time.Time `gorm:"not null;index:idx_alert_ts,sort:desc"`

	EventType   string   `gorm:"not null"`
	Severity    Severity `gorm:"not null;index"`
	SignatureID *int
	Signature   string
	Category    string

	DeviceID *string `gorm:"index"`
	SrcIP    string
	DstIP    string
	DstPort  *int
	Protocol string

	Acknowledged   bool `gorm:"not null;default:false;index"`
	AcknowledgedAt *time.Time
	AcknowledgedBy *string // User.ID

	IsFalsePositive bool `gorm:"not null;default:false"`
	AutoQuarantined bool `gorm:"not null;default:false"`

	RawPayload string  `gorm:"type:text"`
	EventKey   *string `gorm:"uniqueIndex" json:"-"`

	Device *Device
}

type DNSDomain struct {
	ID       uint   `gorm:"primaryKey"`
	DeviceID string `gorm:"not null;index:idx_dns_dev_domain,unique"`
	Domain   string `gorm:"not null;index:idx_dns_dev_domain,unique"`

	QueryCount int       `gorm:"not null;default:1"`
	FirstSeen  time.Time `gorm:"not null"`
	LastSeen   time.Time `gorm:"not null"`

	IsNew     bool `gorm:"not null;default:true;index"`
	IsTrusted bool `gorm:"not null;default:false"`
	IsBlocked bool `gorm:"not null;default:false"`
}

const (
	RegistryMAL = "MA-L"
	RegistryMAM = "MA-M"
	RegistryMAS = "MA-S"
)

type OUIVendor struct {
	Prefix    string `gorm:"primaryKey"`
	PrefixLen int    `gorm:"primaryKey"` // 24|28|36
	Vendor    string `gorm:"not null"`
	Registry  string `gorm:"not null"`
}

func (OUIVendor) TableName() string { return "oui_vendors" }

var OUIPrefixLengths = [...]int{36, 28, 24}
