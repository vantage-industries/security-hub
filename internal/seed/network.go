package seed

import (
	"fmt"
	"time"

	"gorm.io/gorm"

	"security-hub/internal/models"
)

// Policy profile names. CLAUDE.md 9 lists five; cloud_native_egress is the sixth, added because
// five profiles cannot cover seven deployed VLANs — VLAN 30 (devices requiring vendor cloud) has
// no sensible match among them (DECISIONS.md A34).
const (
	ProfileQuarantineLockdown = "quarantine_lockdown"
	ProfileIoTStrict          = "iot_strict"
	ProfileCamNoInternet      = "cam_no_internet"
	ProfileTrustedOpen        = "trusted_open"
	ProfileGuestInternetOnly  = "guest_internet_only"
	ProfileCloudNativeEgress  = "cloud_native_egress"
)

func port(p int) *int { return &p }

// seedPolicyProfiles creates the built-in profiles and returns their IDs by name.
func seedPolicyProfiles(tx *gorm.DB) (map[string]uint, error) {
	profiles := []models.PolicyProfile{
		{
			Name:        ProfileQuarantineLockdown,
			Description: "New and suspicious devices. DHCP and DNS only; no internet, no peers.",
			IsBuiltin:   true,
			Rules: []models.PolicyRule{
				{Priority: 10, Direction: models.DirectionEgress, DstZone: "any", Protocol: "udp", DstPort: port(53), Action: models.ActionAccept, Comment: "dns to the hub"},
				{Priority: 20, Direction: models.DirectionEgress, DstZone: "any", Protocol: "udp", DstPort: port(67), Action: models.ActionAccept, Comment: "dhcp"},
				{Priority: 30, Direction: models.DirectionInterVLAN, DstZone: "any", Action: models.ActionDrop, Comment: "no lateral movement"},
				{Priority: 40, Direction: models.DirectionEgress, DstZone: "internet", Action: models.ActionDrop, Comment: "no internet until classified"},
			},
		},
		{
			Name:        ProfileIoTStrict,
			Description: "Offline and hybrid IoT. Local control only; internet denied by default.",
			IsBuiltin:   true,
			Rules: []models.PolicyRule{
				{Priority: 10, Direction: models.DirectionEgress, DstZone: "any", Protocol: "udp", DstPort: port(53), Action: models.ActionAccept, Comment: "dns"},
				{Priority: 20, Direction: models.DirectionEgress, DstZone: "any", Protocol: "udp", DstPort: port(123), Action: models.ActionAccept, Comment: "ntp"},
				{Priority: 30, Direction: models.DirectionEgress, DstZone: fmt.Sprintf("vlan:%d", models.VLANServices), Protocol: "tcp", Action: models.ActionAccept, Comment: "reach home automation"},
				{Priority: 40, Direction: models.DirectionInterVLAN, DstZone: "any", Action: models.ActionDrop, Comment: "no other lateral traffic"},
				{Priority: 50, Direction: models.DirectionEgress, DstZone: "internet", Action: models.ActionDrop, Comment: "no vendor cloud"},
			},
		},
		{
			Name:        ProfileCamNoInternet,
			Description: "IP cameras. Local streaming only; internet blocked outright.",
			IsBuiltin:   true,
			Rules: []models.PolicyRule{
				{Priority: 10, Direction: models.DirectionEgress, DstZone: "any", Protocol: "udp", DstPort: port(53), Action: models.ActionAccept, Comment: "dns"},
				{Priority: 20, Direction: models.DirectionEgress, DstZone: "any", Protocol: "udp", DstPort: port(123), Action: models.ActionAccept, Comment: "ntp for timestamps"},
				{Priority: 30, Direction: models.DirectionIngress, DstZone: fmt.Sprintf("vlan:%d", models.VLANTrusted), Protocol: "tcp", DstPort: port(554), Action: models.ActionAccept, Comment: "rtsp from trusted"},
				{Priority: 40, Direction: models.DirectionEgress, DstZone: "internet", Action: models.ActionDrop, Comment: "cameras never phone home"},
				{Priority: 50, Direction: models.DirectionInterVLAN, DstZone: "any", Action: models.ActionDrop},
			},
		},
		{
			Name:        ProfileTrustedOpen,
			Description: "Phones, laptops, NAS and local services. Full access.",
			IsBuiltin:   true,
			Rules: []models.PolicyRule{
				{Priority: 10, Direction: models.DirectionEgress, DstZone: "internet", Action: models.ActionAccept, Comment: "unrestricted internet"},
				{Priority: 20, Direction: models.DirectionInterVLAN, DstZone: "any", Action: models.ActionAccept, Comment: "may reach other segments"},
				{Priority: 30, Direction: models.DirectionIngress, DstZone: "any", Action: models.ActionAccept},
			},
		},
		{
			Name:        ProfileGuestInternetOnly,
			Description: "Guests. Internet only; the local network is invisible.",
			IsBuiltin:   true,
			Rules: []models.PolicyRule{
				{Priority: 10, Direction: models.DirectionEgress, DstZone: "any", Protocol: "udp", DstPort: port(53), Action: models.ActionAccept, Comment: "dns"},
				{Priority: 20, Direction: models.DirectionEgress, DstZone: "internet", Action: models.ActionAccept, Comment: "internet"},
				{Priority: 30, Direction: models.DirectionInterVLAN, DstZone: "any", Action: models.ActionDrop, Comment: "no access to the household network"},
			},
		},
		{
			Name:        ProfileCloudNativeEgress,
			Description: "Devices that genuinely require a vendor cloud. Outbound HTTPS only, no lateral access.",
			IsBuiltin:   true,
			Rules: []models.PolicyRule{
				{Priority: 10, Direction: models.DirectionEgress, DstZone: "any", Protocol: "udp", DstPort: port(53), Action: models.ActionAccept, Comment: "dns"},
				{Priority: 20, Direction: models.DirectionEgress, DstZone: "any", Protocol: "udp", DstPort: port(123), Action: models.ActionAccept, Comment: "ntp"},
				{Priority: 30, Direction: models.DirectionEgress, DstZone: "internet", Protocol: "tcp", DstPort: port(443), Action: models.ActionAccept, Comment: "vendor cloud over https"},
				{Priority: 40, Direction: models.DirectionEgress, DstZone: "internet", Action: models.ActionDrop, Comment: "nothing else outbound"},
				{Priority: 50, Direction: models.DirectionInterVLAN, DstZone: "any", Action: models.ActionDrop, Comment: "no lateral movement"},
			},
		},
	}

	ids := make(map[string]uint, len(profiles))
	for i := range profiles {
		if err := tx.Create(&profiles[i]).Error; err != nil {
			return nil, fmt.Errorf("seed profile %s: %w", profiles[i].Name, err)
		}
		ids[profiles[i].Name] = profiles[i].ID
	}
	return ids, nil
}

// seedVLANs creates the eight segments from CLAUDE.md 1.
//
// The VID matches the third octet of the addressing scheme, so VLAN 40 is 10.0.40.0/24. VLAN 99 is
// reserved and not deployed: it exists so the UI can show it, but no device may ever be classified
// into it (DECISIONS.md A7).
func seedVLANs(tx *gorm.DB, profiles map[string]uint) error {
	profileID := func(name string) *uint {
		id, ok := profiles[name]
		if !ok {
			return nil
		}
		return &id
	}

	vlans := []models.VLAN{
		{VID: models.VLANQuarantine, Name: "quarantine", DisplayName: "Quarantine",
			SubnetCIDR: "10.0.5.0/24", GatewayIP: "10.0.5.1",
			DHCPPoolStart: "10.0.5.100", DHCPPoolEnd: "10.0.5.200",
			ClientIsolation: true, PolicyProfileID: profileID(ProfileQuarantineLockdown), IsDeployed: true},

		{VID: models.VLANTrusted, Name: "trusted", DisplayName: "Trusted",
			SubnetCIDR: "10.0.10.0/24", GatewayIP: "10.0.10.1",
			DHCPPoolStart: "10.0.10.100", DHCPPoolEnd: "10.0.10.200",
			ClientIsolation: false, PolicyProfileID: profileID(ProfileTrustedOpen), IsDeployed: true},

		{VID: models.VLANGuest, Name: "guest", DisplayName: "Guest",
			SubnetCIDR: "10.0.20.0/24", GatewayIP: "10.0.20.1",
			DHCPPoolStart: "10.0.20.100", DHCPPoolEnd: "10.0.20.200",
			ClientIsolation: true, PolicyProfileID: profileID(ProfileGuestInternetOnly), IsDeployed: true},

		{VID: models.VLANCloudNative, Name: "cloud_native", DisplayName: "Cloud-dependent",
			SubnetCIDR: "10.0.30.0/24", GatewayIP: "10.0.30.1",
			DHCPPoolStart: "10.0.30.100", DHCPPoolEnd: "10.0.30.200",
			ClientIsolation: true, PolicyProfileID: profileID(ProfileCloudNativeEgress), IsDeployed: true},

		{VID: models.VLANCam, Name: "cam", DisplayName: "Cameras",
			SubnetCIDR: "10.0.40.0/24", GatewayIP: "10.0.40.1",
			DHCPPoolStart: "10.0.40.100", DHCPPoolEnd: "10.0.40.200",
			ClientIsolation: true, PolicyProfileID: profileID(ProfileCamNoInternet), IsDeployed: true},

		{VID: models.VLANIoT, Name: "iot", DisplayName: "IoT",
			SubnetCIDR: "10.0.50.0/24", GatewayIP: "10.0.50.1",
			DHCPPoolStart: "10.0.50.100", DHCPPoolEnd: "10.0.50.200",
			ClientIsolation: true, PolicyProfileID: profileID(ProfileIoTStrict), IsDeployed: true},

		{VID: models.VLANServices, Name: "services", DisplayName: "Local services",
			SubnetCIDR: "10.0.60.0/24", GatewayIP: "10.0.60.1",
			DHCPPoolStart: "10.0.60.100", DHCPPoolEnd: "10.0.60.200",
			ClientIsolation: false, PolicyProfileID: profileID(ProfileTrustedOpen), IsDeployed: true},

		// Reserved. No profile, not deployed.
		{VID: models.VLANManagement, Name: "management", DisplayName: "Management",
			SubnetCIDR: "10.0.99.0/24", GatewayIP: "10.0.99.1",
			ClientIsolation: true, PolicyProfileID: nil, IsDeployed: false},
	}

	for i := range vlans {
		if err := tx.Create(&vlans[i]).Error; err != nil {
			return fmt.Errorf("seed vlan %d: %w", vlans[i].VID, err)
		}
	}
	return nil
}

// seedWiFiSettings creates the singleton row.
//
// CLAUDE.md 9 omits it, which would leave GET /wifi/settings returning 404 on a fresh appliance
// (DECISIONS.md A32). One SSID only: SSID-per-VLAN is forbidden because it breaks the
// reclassification flow (CLAUDE.md 1).
func seedWiFiSettings(tx *gorm.DB) error {
	settings := models.WiFiSettings{
		ID: models.WiFiSettingsID, SSID: "SecurityHub",
		SecurityMode: "wpa2_wpa3_mixed",
		PMFEnabled:   true, PMFRequired: false,
		MinPSKEntropy: 20, Channel: 6, Band: "dual",
		UpdatedAt: time.Now().UTC(),
	}
	if err := tx.Create(&settings).Error; err != nil {
		return fmt.Errorf("seed wifi settings: %w", err)
	}
	return nil
}

// seedOUIVendors covers the lab vendors, including one MA-M and one MA-S entry so the longest-
// prefix match is genuinely exercised rather than always resolving at 24 bits (CLAUDE.md 9, 13.12).
func seedOUIVendors(tx *gorm.DB) error {
	vendors := []models.OUIVendor{
		// MA-L, 24-bit.
		{Prefix: "5ce931", PrefixLen: 24, Vendor: "TP-Link Technologies", Registry: models.RegistryMAL},
		{Prefix: "a42bb0", PrefixLen: 24, Vendor: "TP-Link Technologies", Registry: models.RegistryMAL},
		{Prefix: "286c07", PrefixLen: 24, Vendor: "Xiaomi Communications", Registry: models.RegistryMAL},
		{Prefix: "7811dc", PrefixLen: 24, Vendor: "Xiaomi Communications", Registry: models.RegistryMAL},
		{Prefix: "54ef44", PrefixLen: 24, Vendor: "Lumi United Technology (Aqara)", Registry: models.RegistryMAL},
		{Prefix: "8c85c1", PrefixLen: 24, Vendor: "Anker Innovations (eufy)", Registry: models.RegistryMAL},
		{Prefix: "c83a35", PrefixLen: 24, Vendor: "Tenda Technology", Registry: models.RegistryMAL},
		{Prefix: "b827eb", PrefixLen: 24, Vendor: "Raspberry Pi Foundation", Registry: models.RegistryMAL},
		{Prefix: "dca632", PrefixLen: 24, Vendor: "Raspberry Pi Trading", Registry: models.RegistryMAL},
		{Prefix: "001a11", PrefixLen: 24, Vendor: "Google", Registry: models.RegistryMAL},
		{Prefix: "f0272d", PrefixLen: 24, Vendor: "Synology", Registry: models.RegistryMAL},

		// MA-M, 28-bit: a smaller block carved out of a 24-bit prefix. A lookup for
		// 8c1f640... must resolve here, not to the MA-L entry below it.
		{Prefix: "8c1f64c", PrefixLen: 28, Vendor: "Shenzhen Sensor Works (MA-M)", Registry: models.RegistryMAM},

		// MA-S, 36-bit: smaller still, and nested inside the same space, so the 36 -> 28 -> 24
		// ordering is what decides the answer.
		{Prefix: "8c1f64c1a", PrefixLen: 36, Vendor: "Precision IoT Modules (MA-S)", Registry: models.RegistryMAS},

		// The 24-bit block containing both of the above.
		{Prefix: "8c1f64", PrefixLen: 24, Vendor: "IEEE Registration Authority", Registry: models.RegistryMAL},
	}

	for i := range vendors {
		if err := tx.Create(&vendors[i]).Error; err != nil {
			return fmt.Errorf("seed oui %s: %w", vendors[i].Prefix, err)
		}
	}
	return nil
}

// seedNonProfileRules adds the hand-authored and automatic rules that make the deviation report
// meaningful (DECISIONS.md A33).
func seedNonProfileRules(tx *gorm.DB) error {
	now := time.Now().UTC()
	future := now.Add(45 * time.Minute)

	trusted := models.VLANTrusted
	iot := models.VLANIoT
	cam := models.VLANCam

	rules := []models.FirewallRule{
		{Scope: models.ScopeVLAN, VLANID: &trusted, Origin: models.OriginUser,
			Priority: 5, Direction: models.DirectionEgress, Protocol: "tcp", DstPort: port(22),
			DstZone: "internet", Action: models.ActionAccept,
			Enabled: true, Comment: "operator exception: ssh to a remote host",
			CreatedAt: now, UpdatedAt: now},

		{Scope: models.ScopeVLAN, VLANID: &iot, Origin: models.OriginUser,
			Priority: 15, Direction: models.DirectionEgress, DstDomain: "firmware.example.net",
			DstZone: "internet", Protocol: "tcp", DstPort: port(443), Action: models.ActionAccept,
			Enabled: true, Comment: "operator exception: firmware updates",
			CreatedAt: now, UpdatedAt: now},

		// An automatic isolation rule with a future expiry, so the active predicate has something
		// non-trivial to filter on.
		{Scope: models.ScopeVLAN, VLANID: &cam, Origin: models.OriginIDSAuto,
			Priority: 1, Direction: models.DirectionEgress, DstZone: "internet",
			Action: models.ActionDrop, ExpiresAt: &future, Enabled: true,
			Comment:   "ids: suspicious outbound activity, auto-isolated",
			CreatedAt: now, UpdatedAt: now},
	}

	for i := range rules {
		if err := tx.Create(&rules[i]).Error; err != nil {
			return fmt.Errorf("seed non-profile rule %d: %w", i, err)
		}
	}
	return nil
}
