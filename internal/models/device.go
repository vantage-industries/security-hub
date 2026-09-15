package models

import (
	"time"

	"gorm.io/gorm"
)

type Device struct {
	gorm.Model
	ID          string  `gorm:"primarykey;type:text"`
	PSKID       *string `gorm:"uniqueIndex"`
	DisplayName string  // user-assigned label
	VendorName  string  // from OUI lookup or fingerprint
	ModelName   string

	VLANID uint `gorm:"not null;index"`
	VLAN   VLAN `gorm:"foreignKey:VLANID;references:VID"`

	Classification  Classification `gorm:"not null;index"`
	ClassifiedBy    ClassifiedBy   `gorm:"not null"`
	ClassifiedAt    *time.Time
	OnboardingState OnboardingState `gorm:"not null;default:pending;index"`

	FirstSeen time.Time `gorm:"not null"`
	LastSeen  *time.Time
	IsActive  bool `gorm:"not null;default:true"`
	Notes     string

	SetupWindowRequested bool `gorm:"not null;default:false;index"`
	SetupWindowArmedAt   *time.Time
	ReservedIP           *string `gorm:"index"`
	RenewalRequestedAt   *time.Time

	MACs         []DeviceMAC         `gorm:"constraint:OnDelete:CASCADE"`
	Leases       []IPLease           `gorm:"constraint:OnDelete:CASCADE"`
	Sessions     []DeviceSession     `gorm:"constraint:OnDelete:CASCADE"`
	Fingerprints []DeviceFingerprint `gorm:"constraint:OnDelete:CASCADE"`
	PSKs         []DevicePSK         `gorm:"constraint:OnDelete:CASCADE"`
}

type DeviceMAC struct {
	ID       uint   `gorm:"primaryKey"`
	DeviceID string `gorm:"not null;index"`
	MAC      string `gorm:"uniqueIndex;not null"`

	IsRandomized bool   `gorm:"not null;default:false"`
	OUIVendor    string `gorm:"column:oui_vendor"`

	FirstSeen time.Time `gorm:"not null"`
	LastSeen  *time.Time
}

type IPLease struct {
	ID        uint   `gorm:"primaryKey"`
	DeviceID  string `gorm:"not null;index:idx_lease_current"`
	MAC       string `gorm:"not null"`
	IPAddress string `gorm:"not null"`
	VLANID    uint   `gorm:"not null"`

	IsStatic  bool `gorm:"not null;default:false"` // DHCP reservation
	IsCurrent bool `gorm:"not null;default:true;index:idx_lease_current"`

	LeaseStart time.Time `gorm:"not null"`
	LeaseEnd   *time.Time
}

type DeviceSession struct {
	ID       uint   `gorm:"primaryKey"`
	DeviceID string `gorm:"not null;index:idx_session_device"`
	MAC      string `gorm:"not null"`
	VLANID   uint   `gorm:"not null"`

	ConnectedAt    time.Time `gorm:"not null;index:idx_session_device,sort:desc"`
	DisconnectedAt *time.Time
	DisconnectCode *int // 802.11 reason code
}

const (
	FingerprintDHCPOpt55 = "dhcp_opt55"
	FingerprintDHCPOpt60 = "dhcp_opt60"
	FingerprintMDNS      = "mdns"
	FingerprintSSDP      = "ssdp"
	FingerprintTLSJA3    = "tls_ja3"
	FingerprintTLSJA4    = "tls_ja4"
	FingerprintHTTPUA    = "http_ua"
)

type DeviceFingerprint struct {
	ID         uint   `gorm:"primaryKey"`
	DeviceID   string `gorm:"not null;index"`
	Source     string `gorm:"not null"`
	Value      string `gorm:"not null"`
	Confidence float64
	ObservedAt time.Time `gorm:"not null"`
}

type DevicePSK struct {
	ID       uint   `gorm:"primaryKey"`
	DeviceID string `gorm:"not null;index"`
	PSKID    string `gorm:"uniqueIndex;not null"`

	Status        PSKStatus `gorm:"not null;index"`
	CreatedAt     time.Time `gorm:"not null"`
	RevokedAt     *time.Time
	RevokedReason string // rotated|revoked|onboarding_rejected|device_deleted
}
