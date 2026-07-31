package dto

import (
	"security-hub/internal/models"
)

// DTOs are separate from GORM models by design (CLAUDE.md 10): the API contract stays stable
// while the schema changes underneath it, and a credential field added to a model can never reach
// a response by accident, because nothing here reflects over a model struct.
//
// MAC addresses are stored normalised and formatted as aa:bb:cc:dd:ee:ff only here.

// Device is the device representation returned by GET /devices and GET /devices/:id.
type Device struct {
	ID              string  `json:"id"`
	DisplayName     string  `json:"display_name"`
	VendorName      string  `json:"vendor_name"`
	ModelName       string  `json:"model_name"`
	VLANID          uint    `json:"vlan_id"`
	VLANName        string  `json:"vlan_name,omitempty"`
	Classification  string  `json:"classification"`
	ClassifiedBy    string  `json:"classified_by"`
	ClassifiedAt    *string `json:"classified_at"`
	OnboardingState string  `json:"onboarding_state"`
	FirstSeen       string  `json:"first_seen"`
	LastSeen        *string `json:"last_seen"`
	IsActive        bool    `json:"is_active"`
	Notes           string  `json:"notes"`

	// HasPSK reports whether the device currently holds a credential, without disclosing its
	// identifier. The PSK secret is never exposed here; even the identifier is need-to-know.
	HasPSK bool `json:"has_psk"`

	MACs []DeviceMAC `json:"macs,omitempty"`
}

// The current address is deliberately not a field here. Populating it per device would mean either
// an N+1 lease query on every list response or a join this projection does not need — and a field
// that is always empty is worse than no field at all. GET /devices/:id/leases carries it, filtered
// to the current lease.

type DeviceMAC struct {
	MAC          string  `json:"mac"`
	IsRandomized bool    `json:"is_randomized"`
	OUIVendor    string  `json:"oui_vendor,omitempty"`
	FirstSeen    string  `json:"first_seen"`
	LastSeen     *string `json:"last_seen"`
}

func NewDevice(d models.Device) Device {
	device := Device{
		ID:              d.ID,
		DisplayName:     d.DisplayName,
		VendorName:      d.VendorName,
		ModelName:       d.ModelName,
		VLANID:          d.VLANID,
		VLANName:        d.VLAN.Name,
		Classification:  string(d.Classification),
		ClassifiedBy:    string(d.ClassifiedBy),
		ClassifiedAt:    TimestampPtr(d.ClassifiedAt),
		OnboardingState: string(d.OnboardingState),
		FirstSeen:       Timestamp(d.FirstSeen),
		LastSeen:        TimestampPtr(d.LastSeen),
		IsActive:        d.IsActive,
		Notes:           d.Notes,
		HasPSK:          d.PSKID != nil,
	}
	for _, mac := range d.MACs {
		device.MACs = append(device.MACs, NewDeviceMAC(mac))
	}
	return device
}

func NewDeviceMAC(m models.DeviceMAC) DeviceMAC {
	return DeviceMAC{
		MAC:          models.FormatMAC(m.MAC),
		IsRandomized: m.IsRandomized,
		OUIVendor:    m.OUIVendor,
		FirstSeen:    Timestamp(m.FirstSeen),
		LastSeen:     TimestampPtr(m.LastSeen),
	}
}

func NewDevices(devices []models.Device) []Device {
	out := make([]Device, 0, len(devices))
	for _, d := range devices {
		out = append(out, NewDevice(d))
	}
	return out
}

// UpdateDeviceRequest is PATCH /devices/:id. Pointers distinguish "not supplied" from "set to
// empty" — clearing a note is a legitimate edit.
type UpdateDeviceRequest struct {
	DisplayName *string `json:"display_name" validate:"omitempty,max=128"`
	Notes       *string `json:"notes" validate:"omitempty,max=2048"`
}

// ClassifyDeviceRequest is POST /devices/:id/classify.
type ClassifyDeviceRequest struct {
	VLANID uint `json:"vlan_id" validate:"required,gte=1,lte=4094"`
	// Classification is optional: it is derived from the VLAN when omitted, and must agree with it
	// when supplied.
	Classification string `json:"classification" validate:"omitempty,oneof=quarantine trusted guest cloud_native cam iot services"`
}

// ClassifyResponse reports what the reclassification did.
type ClassifyResponse struct {
	Device       Device `json:"device"`
	PreviousVLAN uint   `json:"previous_vlan_id"`
	NewLeaseIP   string `json:"new_lease_ip"`
	RulesApplied int    `json:"rules_applied"`
	Generation   int    `json:"firewall_generation"`
}

// RotatePSKResponse carries the new PSK.
//
// This is the only response in the API that contains a live credential, and it is shown exactly
// once: nothing persists it, so it cannot be retrieved again (DECISIONS.md A10).
type RotatePSKResponse struct {
	PSK     string `json:"psk"`
	Warning string `json:"warning"`
}

// StaticIPRequest is PUT /devices/:id/static-ip.
type StaticIPRequest struct {
	IPAddress string `json:"ip_address" validate:"required,ip"`
}

// InternetWindowRequest is POST /devices/:id/internet-window.
type InternetWindowRequest struct {
	// Bounded at 24 hours: a "timed" grant longer than a day is a permanent rule wearing a
	// disguise, and should be authored as one so it shows up in the deviation report.
	Minutes int `json:"minutes" validate:"required,gte=1,lte=1440"`
}

// Lease, Session and Fingerprint views for the device sub-resources.
type Lease struct {
	ID         uint    `json:"id"`
	MAC        string  `json:"mac"`
	IPAddress  string  `json:"ip_address"`
	VLANID     uint    `json:"vlan_id"`
	IsStatic   bool    `json:"is_static"`
	IsCurrent  bool    `json:"is_current"`
	LeaseStart string  `json:"lease_start"`
	LeaseEnd   *string `json:"lease_end"`
}

func NewLease(l models.IPLease) Lease {
	return Lease{
		ID: l.ID, MAC: models.FormatMAC(l.MAC), IPAddress: l.IPAddress,
		VLANID: l.VLANID, IsStatic: l.IsStatic, IsCurrent: l.IsCurrent,
		LeaseStart: Timestamp(l.LeaseStart), LeaseEnd: TimestampPtr(l.LeaseEnd),
	}
}

func NewLeases(leases []models.IPLease) []Lease {
	out := make([]Lease, 0, len(leases))
	for _, l := range leases {
		out = append(out, NewLease(l))
	}
	return out
}

type DeviceSession struct {
	ID             uint    `json:"id"`
	MAC            string  `json:"mac"`
	VLANID         uint    `json:"vlan_id"`
	ConnectedAt    string  `json:"connected_at"`
	DisconnectedAt *string `json:"disconnected_at"`
	DisconnectCode *int    `json:"disconnect_code"`
}

func NewDeviceSession(s models.DeviceSession) DeviceSession {
	return DeviceSession{
		ID: s.ID, MAC: models.FormatMAC(s.MAC), VLANID: s.VLANID,
		ConnectedAt: Timestamp(s.ConnectedAt), DisconnectedAt: TimestampPtr(s.DisconnectedAt),
		DisconnectCode: s.DisconnectCode,
	}
}

func NewDeviceSessions(sessions []models.DeviceSession) []DeviceSession {
	out := make([]DeviceSession, 0, len(sessions))
	for _, s := range sessions {
		out = append(out, NewDeviceSession(s))
	}
	return out
}

type Fingerprint struct {
	ID         uint    `json:"id"`
	Source     string  `json:"source"`
	Value      string  `json:"value"`
	Confidence float64 `json:"confidence"`
	ObservedAt string  `json:"observed_at"`
}

func NewFingerprints(fps []models.DeviceFingerprint) []Fingerprint {
	out := make([]Fingerprint, 0, len(fps))
	for _, f := range fps {
		out = append(out, Fingerprint{
			ID: f.ID, Source: f.Source, Value: f.Value,
			Confidence: f.Confidence, ObservedAt: Timestamp(f.ObservedAt),
		})
	}
	return out
}

// ApproveOnboardingRequest is POST /onboarding/:id/approve.
type ApproveOnboardingRequest struct {
	VLANID      uint   `json:"vlan_id" validate:"required,gte=1,lte=4094"`
	DisplayName string `json:"display_name" validate:"omitempty,max=128"`
}

// ReleaseQuarantineRequest is POST /quarantine/:device_id/release.
type ReleaseQuarantineRequest struct {
	TargetVLANID uint `json:"target_vlan_id" validate:"required,gte=1,lte=4094"`
}

// OUILookupResponse is GET /oui/lookup.
type OUILookupResponse struct {
	MAC        string `json:"mac"`
	Vendor     string `json:"vendor"`
	Randomized bool   `json:"randomized"`
	Found      bool   `json:"found"`
}
