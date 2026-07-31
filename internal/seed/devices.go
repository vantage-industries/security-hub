package seed

import (
	"fmt"
	"time"

	"gorm.io/gorm"

	"security-hub/internal/models"
)

// seedDevices creates the lab inventory from CLAUDE.md 9 and returns the devices by label.
//
// Two of the trusted phones carry randomised MACs (locally administered bit set), which is what
// exercises the fingerprint path: a MAC-anchored identity would see them as new hardware on every
// association, which is precisely why identity is anchored to the PSK instead (CLAUDE.md 1).
func seedDevices(tx *gorm.DB) (map[string]models.Device, error) {
	now := time.Now().UTC()
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	at := func(d time.Duration) *time.Time { t := now.Add(-d); return &t }

	specs := []deviceSpec{
		// VLAN 40: cameras.
		{key: "tapo_c200", name: "Living Room Camera", vendor: "TP-Link Technologies", model: "Tapo C200",
			vlan: models.VLANCam, mac: "5ce931a1b2c3", ip: "10.0.40.101",
			firstSeen: ago(60 * 24 * time.Hour), classifiedAgo: 59 * 24 * time.Hour},
		{key: "eufy_2k", name: "Hallway Camera", vendor: "Anker Innovations (eufy)", model: "Indoor Cam 2K",
			vlan: models.VLANCam, mac: "8c85c1d4e5f6", ip: "10.0.40.102",
			firstSeen: ago(45 * 24 * time.Hour), classifiedAgo: 44 * 24 * time.Hour},

		// VLAN 50: offline / hybrid IoT.
		{key: "tapo_p100", name: "Kitchen Plug", vendor: "TP-Link Technologies", model: "Tapo P100",
			vlan: models.VLANIoT, mac: "a42bb01a2b3c", ip: "10.0.50.101",
			firstSeen: ago(90 * 24 * time.Hour), classifiedAgo: 89 * 24 * time.Hour},
		{key: "aqara_lock", name: "Front Door Lock", vendor: "Lumi United Technology (Aqara)", model: "Smart Lock U200 Lite",
			vlan: models.VLANIoT, mac: "54ef44aabbcc", ip: "10.0.50.102",
			firstSeen: ago(30 * 24 * time.Hour), classifiedAgo: 29 * 24 * time.Hour},

		// VLAN 30: genuinely needs a vendor cloud.
		{key: "xiaomi_vacuum", name: "Robot Vacuum", vendor: "Xiaomi Communications", model: "Robot Vacuum X20+",
			vlan: models.VLANCloudNative, mac: "286c07112233", ip: "10.0.30.101",
			firstSeen: ago(120 * 24 * time.Hour), classifiedAgo: 119 * 24 * time.Hour},

		// VLAN 10: trusted. The two phones randomise their MACs.
		{key: "phone_a", name: "Phone (Anna)", vendor: "", model: "",
			vlan: models.VLANTrusted, mac: "6a3f2e1d0c9b", randomized: true, ip: "10.0.10.101",
			firstSeen: ago(200 * 24 * time.Hour), classifiedAgo: 199 * 24 * time.Hour,
			classifiedBy: models.ByAutoFingerprint},
		{key: "phone_b", name: "Phone (Marek)", vendor: "", model: "",
			vlan: models.VLANTrusted, mac: "ee11aa22bb33", randomized: true, ip: "10.0.10.102",
			firstSeen: ago(180 * 24 * time.Hour), classifiedAgo: 179 * 24 * time.Hour,
			classifiedBy: models.ByAutoFingerprint},
		{key: "laptop", name: "Laptop", vendor: "Google", model: "Pixelbook",
			vlan: models.VLANTrusted, mac: "001a11445566", ip: "10.0.10.103",
			firstSeen: ago(150 * 24 * time.Hour), classifiedAgo: 149 * 24 * time.Hour},
		{key: "nas", name: "NAS", vendor: "Synology", model: "DS923+",
			vlan: models.VLANTrusted, mac: "f0272d778899", ip: "10.0.10.104",
			firstSeen: ago(300 * 24 * time.Hour), classifiedAgo: 299 * 24 * time.Hour},

		// VLAN 20: guest.
		{key: "guest_phone", name: "Guest Device", vendor: "Xiaomi Communications", model: "Redmi Note",
			vlan: models.VLANGuest, mac: "7811dcaabb01", ip: "10.0.20.101",
			firstSeen: ago(3 * 24 * time.Hour), classifiedAgo: 3 * 24 * time.Hour},

		// VLAN 60: local services.
		{key: "home_assistant", name: "Home Assistant", vendor: "Raspberry Pi Foundation", model: "Raspberry Pi 4",
			vlan: models.VLANServices, mac: "b827eb010203", ip: "10.0.60.101",
			firstSeen: ago(250 * 24 * time.Hour), classifiedAgo: 249 * 24 * time.Hour},

		// VLAN 5: two awaiting onboarding (never classified), one placed there by the IDS.
		{key: "unknown_1", name: "", vendor: "Precision IoT Modules (MA-S)", model: "",
			vlan: models.VLANQuarantine, mac: "8c1f64c1a001", ip: "10.0.5.101",
			firstSeen: ago(2 * time.Hour), pending: true},
		{key: "unknown_2", name: "", vendor: "Shenzhen Sensor Works (MA-M)", model: "",
			vlan: models.VLANQuarantine, mac: "8c1f64c20002", ip: "10.0.5.102",
			firstSeen: ago(20 * time.Minute), pending: true},
		{key: "ids_quarantined", name: "Garage Sensor", vendor: "Lumi United Technology (Aqara)", model: "Motion Sensor P1",
			vlan: models.VLANQuarantine, mac: "54ef44ddeeff", ip: "10.0.5.103",
			firstSeen: ago(40 * 24 * time.Hour), classifiedAgo: 6 * time.Hour,
			classifiedBy: models.ByIDSQuarantine},

		// Inactive, for the history view.
		{key: "tenda_a301", name: "Tenda A301 (retired)", vendor: "Tenda Technology", model: "A301",
			vlan: models.VLANTrusted, mac: "c83a35998877", ip: "",
			firstSeen: ago(400 * 24 * time.Hour), classifiedAgo: 399 * 24 * time.Hour,
			inactive: true},
	}

	devices := make(map[string]models.Device, len(specs))
	for _, spec := range specs {
		device, err := spec.create(tx, now, at)
		if err != nil {
			return nil, err
		}
		devices[spec.key] = device
	}
	return devices, nil
}

type deviceSpec struct {
	key           string
	name          string
	vendor        string
	model         string
	vlan          uint
	mac           string
	randomized    bool
	ip            string
	firstSeen     time.Time
	classifiedAgo time.Duration
	classifiedBy  models.ClassifiedBy
	pending       bool
	inactive      bool
}

func (s deviceSpec) create(tx *gorm.DB, now time.Time, at func(time.Duration) *time.Time) (models.Device, error) {
	class, ok := models.ClassificationForVLAN(s.vlan)
	if !ok {
		return models.Device{}, fmt.Errorf("seed device %s: vlan %d has no classification", s.key, s.vlan)
	}

	by := s.classifiedBy
	if by == "" {
		by = models.ByUser
	}

	device := models.Device{
		DisplayName: s.name, VendorName: s.vendor, ModelName: s.model,
		VLANID: s.vlan, Classification: class, ClassifiedBy: by,
		FirstSeen: s.firstSeen, IsActive: !s.inactive,
	}

	switch {
	case s.pending:
		// Never classified: ClassifiedAt stays nil, which is what distinguishes a device awaiting a
		// human decision from one the IDS quarantined (DECISIONS.md A22).
		device.OnboardingState = models.OnboardingPending
	default:
		device.ClassifiedAt = at(s.classifiedAgo)
		device.OnboardingState = models.OnboardingApproved
	}

	if !s.inactive {
		device.LastSeen = at(5 * time.Minute)
		pskID := "psk-" + s.key
		device.PSKID = &pskID
	}

	if err := tx.Create(&device).Error; err != nil {
		return models.Device{}, fmt.Errorf("seed device %s: %w", s.key, err)
	}

	// A randomised address carries no vendor registration, so OUIVendor stays empty — resolving
	// one would be a fabrication rather than a lookup.
	ouiVendor := s.vendor
	if s.randomized {
		ouiVendor = ""
	}
	mac := models.DeviceMAC{
		DeviceID: device.ID, MAC: s.mac, IsRandomized: s.randomized,
		OUIVendor: ouiVendor, FirstSeen: s.firstSeen, LastSeen: at(5 * time.Minute),
	}
	if err := tx.Create(&mac).Error; err != nil {
		return models.Device{}, fmt.Errorf("seed mac for %s: %w", s.key, err)
	}
	device.MACs = []models.DeviceMAC{mac}

	if !s.inactive && device.PSKID != nil {
		psk := models.DevicePSK{
			DeviceID: device.ID, PSKID: *device.PSKID,
			Status: models.PSKActive, CreatedAt: s.firstSeen,
		}
		if err := tx.Create(&psk).Error; err != nil {
			return models.Device{}, fmt.Errorf("seed psk for %s: %w", s.key, err)
		}
	}

	if s.ip != "" {
		lease := models.IPLease{
			DeviceID: device.ID, MAC: s.mac, IPAddress: s.ip, VLANID: s.vlan,
			IsCurrent: true, LeaseStart: s.firstSeen,
		}
		if err := tx.Create(&lease).Error; err != nil {
			return models.Device{}, fmt.Errorf("seed lease for %s: %w", s.key, err)
		}
	}

	if err := seedDeviceSessions(tx, device, s, now); err != nil {
		return models.Device{}, err
	}
	if s.randomized {
		if err := seedFingerprints(tx, device, now); err != nil {
			return models.Device{}, err
		}
	}
	return device, nil
}

// seedDeviceSessions creates 2-5 historical associations per active device (CLAUDE.md 9).
func seedDeviceSessions(tx *gorm.DB, device models.Device, spec deviceSpec, now time.Time) error {
	if spec.inactive {
		// One closed session, so the history view has something to show for a retired device.
		disconnected := now.Add(-390 * 24 * time.Hour)
		code := 3 // deauthenticated because sending station is leaving
		session := models.DeviceSession{
			DeviceID: device.ID, MAC: spec.mac, VLANID: spec.vlan,
			ConnectedAt:    now.Add(-400 * 24 * time.Hour),
			DisconnectedAt: &disconnected, DisconnectCode: &code,
		}
		return tx.Create(&session).Error
	}

	count := 2 + len(device.ID)%4 // 2-5, deterministic from the UUID
	for i := 0; i < count; i++ {
		connected := now.Add(-time.Duration(i+1) * 26 * time.Hour)
		session := models.DeviceSession{
			DeviceID: device.ID, MAC: spec.mac, VLANID: spec.vlan, ConnectedAt: connected,
		}
		// The most recent session is still open; the rest are closed.
		if i > 0 {
			ended := connected.Add(20 * time.Hour)
			code := 8 // deauthenticated because sending station is leaving BSS
			session.DisconnectedAt = &ended
			session.DisconnectCode = &code
		}
		if err := tx.Create(&session).Error; err != nil {
			return fmt.Errorf("seed session for %s: %w", spec.key, err)
		}
	}
	return nil
}

// seedFingerprints gives the randomising clients something to be identified by, since their MAC
// tells us nothing.
func seedFingerprints(tx *gorm.DB, device models.Device, now time.Time) error {
	fingerprints := []models.DeviceFingerprint{
		{DeviceID: device.ID, Source: models.FingerprintDHCPOpt55,
			Value: "1,3,6,15,26,28,51,58,59,43", Confidence: 0.72, ObservedAt: now.Add(-26 * time.Hour)},
		{DeviceID: device.ID, Source: models.FingerprintMDNS,
			Value: "_companion-link._tcp", Confidence: 0.85, ObservedAt: now.Add(-25 * time.Hour)},
		{DeviceID: device.ID, Source: models.FingerprintTLSJA4,
			Value: "t13d1516h2_8daaf6152771_02713d6af862", Confidence: 0.91, ObservedAt: now.Add(-2 * time.Hour)},
	}
	for i := range fingerprints {
		if err := tx.Create(&fingerprints[i]).Error; err != nil {
			return fmt.Errorf("seed fingerprint: %w", err)
		}
	}
	return nil
}
