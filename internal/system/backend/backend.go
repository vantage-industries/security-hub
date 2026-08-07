package backend

import (
	"fmt"
	"time"

	"gorm.io/gorm"

	"security-hub/internal/config"
	"security-hub/internal/system"
	"security-hub/internal/system/mock"
)

type Options struct {
	DB        *gorm.DB
	DeviceKey string
	Hostname  string
	Network   config.NetworkConfig
	Paths     config.SystemPathsConfig
	DBPath    string // database file location, for statfs and factory reset
	Version   string // reported by SystemController.Info

	// HostapdInterface names the BSS carrying the per-device-PSK SSID; empty lets hostapd_cli
	// pick, which is only unambiguous on a single-BSS appliance.
	HostapdInterface string

	// NftFamily and NftTable locate the deployed ruleset holding the internet-window sets.
	NftFamily string
	NftTable  string

	// ManagementVLANInterface is the interface of the segment an on-LAN operator administers
	// from, resolved from network.management_vlan.
	ManagementVLANInterface string

	// FirewallGenerationDir and FirewallConfirmWindow configure the nft applier's on-disk
	// generation store and its dead-man switch.
	FirewallGenerationDir string
	FirewallConfirmWindow time.Duration

	// RetireNftFamily and RetireNftTable name a legacy table deleted in the same nft
	// transaction as the first apply. Leaving two rulesets registered at the same hooks is the
	// one outcome the cutover must avoid.
	RetireNftFamily, RetireNftTable string
}

func New(name string, opts Options) (system.Set, error) {
	switch name {
	case config.BackendMock, "":
		return MockSet(opts), nil
	case config.BackendLinux:
		return newLinux(opts)
	default:
		return system.Set{}, fmt.Errorf("unknown system backend %q (want %q or %q)",
			name, config.BackendMock, config.BackendLinux)
	}
}

// FirewallOptionsFrom lifts the renderer's non-database inputs out of config. It lives here so
// the mock and linux backends cannot drift into rendering different rulesets from the same
// configuration — the management whitelist in particular must be identical in both.
func FirewallOptionsFrom(opts Options) mock.FirewallOptions {
	return mock.FirewallOptions{
		WANInterface:            opts.Network.WANInterface,
		DNSInterception:         opts.Network.DNSInterception,
		ManagementInterfaces:    opts.Network.ManagementInterfaces,
		ManagementVLANInterface: opts.ManagementVLANInterface,
		ManagementPorts:         opts.Network.ManagementPorts,
		IDSQueue:                opts.Network.IDSQueue,
	}
}

func MockSet(opts Options) system.Set {
	return system.Set{
		Hostapd:   mock.NewHostapdManager(),
		Firewall:  mock.NewFirewallRenderer(opts.DB, FirewallOptionsFrom(opts)),
		DHCP:      mock.NewDHCPManager(),
		Windows:   mock.NewInternetWindowManager(),
		OUI:       mock.NewOUIResolver(opts.DB),
		Suricata:  mock.NewSuricataReader(),
		Control:   mock.NewSystemController(opts.Hostname),
		Secrets:   mock.NewSecretProvider(opts.DeviceKey),
		Preflight: mock.NewPreflightReporter(),
	}
}
