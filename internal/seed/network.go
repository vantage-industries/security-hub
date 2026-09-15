package seed

import (
	"fmt"
	"time"

	"gorm.io/gorm"

	"security-hub/internal/models"
)

const (
	ProfileQuarantineLockdown = "quarantine_lockdown"
	ProfileIoTStrict          = "iot_strict"
	ProfileCamNoInternet      = "cam_no_internet"
	ProfileTrustedOpen        = "trusted_open"
	ProfileGuestInternetOnly  = "guest_internet_only"
	ProfileCloudNativeEgress  = "cloud_native_egress"
)

func port(p int) *int { return &p }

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
			SubnetCIDR: "192.168.5.0/24", GatewayIP: "192.168.5.1",
			InterfaceName: "br-vlan5",
			DHCPPoolStart: "192.168.5.10", DHCPPoolEnd: "192.168.5.99",
			ClientIsolation: true, PolicyProfileID: profileID(ProfileQuarantineLockdown), IsDeployed: true},

		{VID: models.VLANTrusted, Name: "trusted", DisplayName: "Trusted",
			SubnetCIDR: "192.168.10.0/24", GatewayIP: "192.168.10.1",
			InterfaceName: "br-vlan10",
			DHCPPoolStart: "192.168.10.10", DHCPPoolEnd: "192.168.10.99",
			ClientIsolation: false, PolicyProfileID: profileID(ProfileTrustedOpen), IsDeployed: true},

		{VID: models.VLANGuest, Name: "guest", DisplayName: "Guest",
			SubnetCIDR: "192.168.20.0/24", GatewayIP: "192.168.20.1",
			InterfaceName: "wlan0", IDSInspected: true,
			DHCPPoolStart: "192.168.20.10", DHCPPoolEnd: "192.168.20.99",
			ClientIsolation: true, PolicyProfileID: profileID(ProfileGuestInternetOnly), IsDeployed: true},

		{VID: models.VLANCloudNative, Name: "cloud_native", DisplayName: "Cloud-dependent",
			SubnetCIDR: "192.168.30.0/24", GatewayIP: "192.168.30.1",
			InterfaceName: "br-vlan30", IDSInspected: true,
			DHCPPoolStart: "192.168.30.10", DHCPPoolEnd: "192.168.30.99",
			ClientIsolation: true, PolicyProfileID: profileID(ProfileCloudNativeEgress), IsDeployed: true},

		{VID: models.VLANCam, Name: "cam", DisplayName: "Cameras",
			SubnetCIDR: "192.168.40.0/24", GatewayIP: "192.168.40.1",
			InterfaceName: "br-vlan40", IDSInspected: true,
			DHCPPoolStart: "192.168.40.10", DHCPPoolEnd: "192.168.40.99",
			ClientIsolation: true, PolicyProfileID: profileID(ProfileCamNoInternet), IsDeployed: true},

		{VID: models.VLANIoT, Name: "iot", DisplayName: "IoT",
			SubnetCIDR: "192.168.50.0/24", GatewayIP: "192.168.50.1",
			InterfaceName: "br-vlan50", IDSInspected: true,
			DHCPPoolStart: "192.168.50.10", DHCPPoolEnd: "192.168.50.99",
			ClientIsolation: true, PolicyProfileID: profileID(ProfileIoTStrict), IsDeployed: true},

		{VID: models.VLANServices, Name: "services", DisplayName: "Local services",
			SubnetCIDR: "192.168.60.0/24", GatewayIP: "192.168.60.1",
			InterfaceName: "br-vlan60", IDSInspected: true,
			DHCPPoolStart: "192.168.60.10", DHCPPoolEnd: "192.168.60.99",
			ClientIsolation: false, PolicyProfileID: profileID(ProfileTrustedOpen), IsDeployed: true},

		// Reserved. No profile, not deployed.
		//
		// WARNING: 192.168.99.0/24 follows the VID-is-third-octet rule but collides with the
		// WAN on the deployed appliance (eth0 holds 192.168.99.254/24). Deploying this segment
		// as addressed would make the hub route its own uplink subnet locally and lose its
		// upstream. IsDeployed=false is what keeps that harmless today: the renderer builds
		// @lan_subnets from deployed VLANs only, so this row reaches no ruleset. Renumber
		// either this segment or the WAN before flipping the flag.
		{VID: models.VLANManagement, Name: "management", DisplayName: "Management",
			SubnetCIDR: "192.168.99.0/24", GatewayIP: "192.168.99.1",
			ClientIsolation: true, PolicyProfileID: nil, IsDeployed: false},
	}

	for i := range vlans {
		isolation := vlans[i].ClientIsolation
		if err := tx.Create(&vlans[i]).Error; err != nil {
			return fmt.Errorf("seed vlan %d: %w", vlans[i].VID, err)
		}
		if !isolation {
			if err := forceFalse(tx, &vlans[i], "client_isolation"); err != nil {
				return fmt.Errorf("seed vlan %d: %w", vlans[i].VID, err)
			}
			vlans[i].ClientIsolation = false
		}
	}
	return nil
}

func seedWiFiSettings(tx *gorm.DB) error {
	settings := models.WiFiSettings{
		ID: models.WiFiSettingsID, SSID: onboardingSSID,
		SecurityMode: "wpa2_wpa3_mixed",
		PMFEnabled:   true, PMFRequired: false,
		MinPSKEntropy: 20, DevicePSKLength: 12, Channel: 6, Band: "dual",
		UpdatedAt: time.Now().UTC(),
	}
	if err := tx.Create(&settings).Error; err != nil {
		return fmt.Errorf("seed wifi settings: %w", err)
	}
	return nil
}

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

		{Prefix: "8c1f64c", PrefixLen: 28, Vendor: "Shenzhen Sensor Works (MA-M)", Registry: models.RegistryMAM},
		{Prefix: "8c1f64c1a", PrefixLen: 36, Vendor: "Precision IoT Modules (MA-S)", Registry: models.RegistryMAS},
		{Prefix: "8c1f64", PrefixLen: 24, Vendor: "IEEE Registration Authority", Registry: models.RegistryMAL},
	}

	for i := range vendors {
		if err := tx.Create(&vendors[i]).Error; err != nil {
			return fmt.Errorf("seed oui %s: %w", vendors[i].Prefix, err)
		}
	}
	return nil
}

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
