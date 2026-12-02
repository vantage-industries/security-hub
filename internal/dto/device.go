package dto

import (
	"time"

	"security-hub/internal/models"
	"security-hub/internal/service"
)

type Device struct {
	ID                      string  `json:"id"`
	DisplayName             string  `json:"display_name"`
	VendorName              string  `json:"vendor_name"`
	ModelName               string  `json:"model_name"`
	VLANID                  uint    `json:"vlan_id"`
	VLANName                string  `json:"vlan_name,omitempty"`
	Classification          string  `json:"classification"`
	ClassifiedBy            string  `json:"classified_by"`
	ClassifiedAt            *string `json:"classified_at"`
	OnboardingState         string  `json:"onboarding_state"`
	FirstSeen               string  `json:"first_seen"`
	LastSeen                *string `json:"last_seen"`
	IsActive                bool    `json:"is_active"`
	Notes                   string  `json:"notes"`
	HasPSK                  bool    `json:"has_psk"`
	AwaitingFirstConnection bool    `json:"awaiting_first_connection"`

	IsConnected bool    `json:"is_connected"`
	ConnectedAt *string `json:"connected_at"`

	IPAddress   string   `json:"ip_address,omitempty"`
	IPAddresses []string `json:"ip_addresses,omitempty"`
	IsStaticIP  bool     `json:"is_static_ip"`
	ReservedIP  string   `json:"reserved_ip,omitempty"`

	MACs []DeviceMAC `json:"macs,omitempty"`
}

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

		AwaitingFirstConnection: service.EnrolledButNeverConnected(d),
	}
	for _, mac := range d.MACs {
		device.MACs = append(device.MACs, NewDeviceMAC(mac))
	}

	var since time.Time
	for _, session := range d.Sessions {
		if session.DisconnectedAt != nil {
			continue
		}
		device.IsConnected = true
		if since.IsZero() || session.ConnectedAt.Before(since) {
			since = session.ConnectedAt
		}
	}
	if !since.IsZero() {
		device.ConnectedAt = TimestampPtr(&since)
	}

	if d.ReservedIP != nil {
		device.ReservedIP = *d.ReservedIP
	}

	for _, lease := range d.Leases {
		if !lease.IsCurrent {
			continue
		}
		if device.IPAddress == "" {
			device.IPAddress = lease.IPAddress
			device.IsStaticIP = lease.IsStatic
		}
		device.IPAddresses = append(device.IPAddresses, lease.IPAddress)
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

type UpdateDeviceRequest struct {
	DisplayName *string `json:"display_name" validate:"omitempty,max=128"`
	VendorName  *string `json:"vendor_name" validate:"omitempty,max=128"`
	ModelName   *string `json:"model_name" validate:"omitempty,max=128"`
	Notes       *string `json:"notes" validate:"omitempty,max=2048"`
}
type ClassifyDeviceRequest struct {
	VLANID         uint   `json:"vlan_id" validate:"required,gte=1,lte=4094"`
	Classification string `json:"classification" validate:"omitempty,oneof=quarantine trusted guest cloud_native cam iot services"`
}
type ClassifyResponse struct {
	Device       Device       `json:"device"`
	PreviousVLAN uint         `json:"previous_vlan_id"`
	NewLeaseIP   string       `json:"new_lease_ip"`
	RulesApplied int          `json:"rules_applied"`
	Generation   int          `json:"firewall_generation"` // the desired generation this move bumped
	Sync         FirewallSync `json:"firewall_sync"`
}

func NewClassifyResponse(r service.ClassifyResult) ClassifyResponse {
	return ClassifyResponse{
		Device: NewDevice(r.Device), PreviousVLAN: r.PreviousVLAN,
		NewLeaseIP: r.NewLeaseIP, RulesApplied: r.RulesApplied,
		Generation: r.Generation, Sync: NewFirewallSync(r.Sync),
	}
}

type EnrollDeviceRequest struct {
	DisplayName           string `json:"display_name" validate:"required,max=128"`
	MAC                   string `json:"mac" validate:"omitempty,mac"`
	VendorName            string `json:"vendor_name" validate:"omitempty,max=128"`
	ModelName             string `json:"model_name" validate:"omitempty,max=128"`
	Notes                 string `json:"notes" validate:"omitempty,max=2048"`
	PSK                   string `json:"psk" validate:"omitempty,min=8,max=63"`
	NeedsInternetForSetup bool   `json:"needs_internet_for_setup"`
}

type RotatePSKRequest struct {
	PSK                   string `json:"psk" validate:"omitempty,min=8,max=63"`
	NeedsInternetForSetup bool   `json:"needs_internet_for_setup"`
}

type CredentialResponse struct {
	Device           Device       `json:"device"`
	PSK              string       `json:"psk"`
	PSKID            string       `json:"psk_id"`
	SSID             string       `json:"ssid"`
	QRPayload        string       `json:"wifi_qr_payload"`
	OperatorSupplied bool         `json:"operator_supplied"`
	Generation       int          `json:"firewall_generation"`
	Sync             FirewallSync `json:"credential_sync"`
	Warning          string       `json:"warning"`
}

const credentialShownOnce = "This key is shown once and is not stored anywhere. " +
	"Configure the device now, or rotate the key again."

const credentialOperatorSupplied = "The key you supplied is now live and is not stored anywhere " +
	"the API can read back. Keep your own copy; the appliance cannot show it again."

const credentialNotConvergedYet = "This key is shown once and is not stored anywhere. " +
	"The access point has not confirmed it yet: check GET /firewall/status, and rotate again if " +
	"convergence keeps failing — the device cannot associate until the key reaches hostapd."

func NewCredentialResponse(c service.Credential) CredentialResponse {
	warning := credentialShownOnce
	switch {
	case c.Sync.Status != service.SyncApplied:
		warning = credentialNotConvergedYet
	case c.OperatorSupplied:
		warning = credentialOperatorSupplied
	}
	return CredentialResponse{
		Device: NewDevice(c.Device), PSK: c.PSK, PSKID: c.PSKID,
		SSID: c.SSID, QRPayload: c.QRPayload, OperatorSupplied: c.OperatorSupplied,
		Generation: c.Generation, Sync: NewFirewallSync(c.Sync),
		Warning: warning,
	}
}

type StaticIPRequest struct {
	IPAddress string `json:"ip_address" validate:"required,ip"`
}

type InternetWindowRequest struct {
	Minutes int `json:"minutes" validate:"required,gte=1,lte=1440"`
}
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
	Signature  string  `json:"signature,omitempty"`
	Confidence float64 `json:"confidence"`
	ObservedAt string  `json:"observed_at"`
}

func NewFingerprints(fps []models.DeviceFingerprint) []Fingerprint {
	out := make([]Fingerprint, 0, len(fps))
	for _, f := range fps {
		score := service.ScoreFingerprint(f.Source, f.Value)
		out = append(out, Fingerprint{
			ID: f.ID, Source: f.Source, Value: f.Value, Signature: score.Signature,
			Confidence: f.Confidence, ObservedAt: Timestamp(f.ObservedAt),
		})
	}
	return out
}

type ApproveOnboardingRequest struct {
	VLANID      uint   `json:"vlan_id" validate:"required,gte=1,lte=4094"`
	DisplayName string `json:"display_name" validate:"omitempty,max=128"`
}
type ReleaseQuarantineRequest struct {
	TargetVLANID uint `json:"target_vlan_id" validate:"required,gte=1,lte=4094"`
}
type OUILookupResponse struct {
	MAC        string `json:"mac"`
	Vendor     string `json:"vendor"`
	Randomized bool   `json:"randomized"`
	Found      bool   `json:"found"`
}
