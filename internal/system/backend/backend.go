package backend

import (
	"fmt"
	"time"

	"gorm.io/gorm"

	"security-hub/internal/config"
	"security-hub/internal/system"
	"security-hub/internal/system/mock"
	"security-hub/internal/system/nvd"
)

type Options struct {
	DB                              *gorm.DB
	DeviceKey                       string
	Hostname                        string
	Network                         config.NetworkConfig
	Paths                           config.SystemPathsConfig
	DBPath                          string
	Version                         string
	HostapdInterface                string
	HostapdGuestInterface           string
	NftFamily                       string
	NftTable                        string
	ManagementVLANInterface         string
	FirewallGenerationDir           string
	FirewallConfirmWindow           time.Duration
	RetireNftFamily, RetireNftTable string

	CVE config.CVEConfig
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
		Hostapd:   mock.NewHostapdManager(opts.DB),
		Firewall:  mock.NewFirewallRenderer(opts.DB, FirewallOptionsFrom(opts)),
		DHCP:      mock.NewDHCPManager(opts.DB, mock.WithDemoGuests()),
		Windows:   mock.NewInternetWindowManager(),
		OUI:       mock.NewOUIResolver(opts.DB),
		Suricata:  mock.NewSuricataReader(),
		Resolver:  mock.NewResolverLogReader(),
		Discovery: mock.NewDiscoveryListener(),
		Control:   mock.NewSystemController(opts.Hostname),
		Secrets:   mock.NewSecretProvider(opts.DeviceKey),
		Preflight: mock.NewPreflightReporter(),

		Vulnerability: vulnerabilityCatalog(opts),
	}
}

func vulnerabilityCatalog(opts Options) system.VulnerabilityCatalog {
	if !opts.CVE.Enabled || opts.CVE.Source != config.CVESourceNVD {
		return mock.NewVulnerabilityCatalog()
	}
	return nvd.New(nvd.Options{
		BaseURL:   opts.CVE.NVDBaseURL,
		APIKey:    opts.CVE.NVDAPIKey,
		Timeout:   opts.CVE.RequestTimeout(),
		UserAgent: "securityhub-api/" + opts.Version,
	})
}
