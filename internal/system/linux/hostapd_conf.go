package linux

import (
	"strconv"
	"strings"

	"security-hub/internal/system"
)

func SelectHostapdConfig(files map[string]string, iface string) (path, text string) {
	var only, onlyText string
	var count int
	for p, t := range files {
		count++
		if only == "" || p < only {
			only, onlyText = p, t
		}
	}
	if path, text = SelectHostapdConfigStrict(files, iface); path != "" {
		return path, text
	}
	if count == 1 {
		return only, onlyText
	}
	return "", ""
}

func SelectHostapdConfigStrict(files map[string]string, iface string) (path, text string) {
	if iface == "" {
		return "", ""
	}
	for p, t := range files {
		if DeclaredSetting(t, "interface", '=') != iface {
			continue
		}
		if path == "" || p < path {
			path, text = p, t
		}
	}
	return path, text
}

func ParseRadioSettings(text string) system.RadioSettings {
	r := system.RadioSettings{
		Interface: DeclaredSetting(text, "interface", '='),
		SSID:      DeclaredSetting(text, "ssid", '='),
	}
	if ch, err := strconv.Atoi(DeclaredSetting(text, "channel", '=')); err == nil {
		r.Channel = ch
	}
	r.Band = bandFromHWMode(DeclaredSetting(text, "hw_mode", '='), r.Channel)
	r.SecurityMode = securityMode(
		DeclaredSetting(text, "wpa", '='), DeclaredSetting(text, "wpa_key_mgmt", '='))

	// ieee80211w: 0 disabled, 1 optional, 2 required. Absent means disabled on every hostapd
	// that predates a default, so a missing key is not "unknown".
	switch DeclaredSetting(text, "ieee80211w", '=') {
	case "1":
		r.PMFEnabled = true
	case "2":
		r.PMFEnabled, r.PMFRequired = true, true
	}
	return r
}

func ParsePassphrase(text string) (passphrase, unreadable string) {
	for _, key := range []string{"wpa_passphrase", "sae_password"} {
		if v := DeclaredSetting(text, key, '='); v != "" {
			return v, ""
		}
	}
	if DeclaredSetting(text, "wpa_psk", '=') != "" {
		return "", "the guest BSS declares wpa_psk, a raw 64-hex key with no passphrase to show"
	}
	return "", "the guest hostapd config declares no passphrase"
}

func bandFromHWMode(mode string, channel int) string {
	switch mode {
	case "a":
		return "5"
	case "b", "g":
		return "2_4"
	}
	if channel > 14 {
		return "5"
	}
	if channel > 0 {
		return "2_4"
	}
	return ""
}

func securityMode(wpa, keyMgmt string) string {
	if wpa == "" && keyMgmt == "" {
		return ""
	}
	fields := strings.Fields(strings.ToUpper(keyMgmt))
	var psk, sae bool
	for _, f := range fields {
		switch f {
		case "WPA-PSK", "WPA-PSK-SHA256", "FT-PSK":
			psk = true
		case "SAE", "FT-SAE":
			sae = true
		}
	}
	switch {
	case psk && sae:
		return "wpa2_wpa3_mixed"
	case sae:
		return "wpa3"
	case psk:
		return "wpa2"
	}
	return ""
}
