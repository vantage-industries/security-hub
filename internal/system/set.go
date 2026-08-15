package system

type Set struct {
	Hostapd       HostapdManager
	Firewall      FirewallRenderer
	DHCP          DHCPManager
	Windows       InternetWindowManager
	OUI           OUIResolver
	Suricata      SuricataReader
	Resolver      ResolverLogReader
	Control       SystemController
	Secrets       SecretProvider
	Preflight     PreflightReporter
	Vulnerability VulnerabilityCatalog
}
