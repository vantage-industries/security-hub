package linux

import (
	"strings"

	"security-hub/internal/system"
)

func DeclaredSetting(text, key string, sep byte) string {
	var found string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		rest, ok := strings.CutPrefix(line, key)
		if !ok || len(rest) == 0 || rest[0] != sep {
			continue
		}
		if v := strings.TrimSpace(rest[1:]); v != "" {
			found = v
		}
	}
	return found
}

func BuildDaemonConfigChecks(declaredPSKFile, declaredHostsfile string, paths Paths) []system.PreflightCheck {
	return []system.PreflightCheck{
		daemonPathCheck("hostapd:wpa_psk_file", declaredPSKFile, paths.HostapdPSKFile,
			"hostapd never reads the credentials this API renders, so no enrolled device can associate",
			"add wpa_psk_file= to the hostapd config for the per-device-PSK BSS and restart it"),
		daemonPathCheck("dnsmasq:dhcp-hostsfile", declaredHostsfile, paths.DnsmasqReservations,
			"dnsmasq never reads the reservations this API renders, so a static IP is recorded and never handed out",
			"install deploy/dnsmasq/securityhub.conf into /etc/dnsmasq.d/ and restart dnsmasq"),
	}
}

func BuildServersFileCheck(declared string, paths Paths) system.PreflightCheck {
	return daemonPathCheck("dnsmasq:servers-file", declared, paths.DnsmasqBlocklist,
		"dnsmasq never reads the blocklist this API renders, so a blocked domain still resolves",
		"install deploy/dnsmasq/securityhub.conf into /etc/dnsmasq.d/ and restart dnsmasq")
}

func daemonPathCheck(name, declared, configured, consequence, remedy string) system.PreflightCheck {
	c := system.PreflightCheck{Name: name, Kind: "path", Optional: true}
	switch {
	case configured == "":
		c.OK = true
		c.Detail = "not configured on this side; nothing to agree with"
	case declared == "":
		c.Detail = "the daemon declares no such setting, but this API renders " + configured +
			" — " + consequence + "; " + remedy
	case declared != configured:
		c.Detail = "the daemon reads " + declared + " but this API writes " + configured +
			" — " + consequence
	default:
		c.OK = true
	}
	return c
}
