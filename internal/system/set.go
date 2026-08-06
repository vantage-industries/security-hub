package system

type Set struct {
	Hostapd   HostapdManager
	Firewall  FirewallRenderer
	DHCP      DHCPManager
	Ipset     IpsetManager
	OUI       OUIResolver
	Suricata  SuricataReader
	Control   SystemController
	Secrets   SecretProvider
	Preflight PreflightReporter
}
