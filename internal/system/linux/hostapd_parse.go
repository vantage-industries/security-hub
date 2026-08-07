package linux

import (
	"strconv"
	"strings"
	"time"

	"security-hub/internal/models"
	"security-hub/internal/system"
)

const (
	akmSelectorPSK = "00-0f-ac-2" // WPA2-PSK
	akmSelectorSAE = "00-0f-ac-8" // WPA3-SAE
)

func ParseAllSta(output string, now time.Time) []system.Station {
	var stations []system.Station
	var current *system.Station

	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}

		if key, value, ok := strings.Cut(line, "="); ok {
			if current != nil {
				applyStationField(current, key, value, now)
			}
			continue
		}

		if strings.ContainsAny(line, " \t") {
			continue
		}
		mac, err := models.NormalizeMAC(line)
		if err != nil {
			current = nil
			continue
		}
		stations = append(stations, system.Station{MAC: mac})
		current = &stations[len(stations)-1]
	}
	return stations
}

func applyStationField(st *system.Station, key, value string, now time.Time) {
	switch key {
	case "flags":
		st.IsAuthorized = strings.Contains(value, "[AUTHORIZED]")
		st.SupportedPMF = strings.Contains(value, "[MFP]")
	case "connected_time":
		if seconds, err := strconv.ParseInt(value, 10, 64); err == nil && seconds >= 0 {
			st.ConnectedAt = now.Add(-time.Duration(seconds) * time.Second)
		}
	case "inactive_msec":
		if msec, err := strconv.ParseInt(value, 10, 64); err == nil && msec >= 0 {
			st.LastActivity = now.Add(-time.Duration(msec) * time.Millisecond)
		}
	case "rx_bytes":
		if n, err := strconv.ParseUint(value, 10, 64); err == nil {
			st.RxBytes = n
		}
	case "tx_bytes":
		if n, err := strconv.ParseUint(value, 10, 64); err == nil {
			st.TxBytes = n
		}
	case "signal":
		if dbm, err := strconv.Atoi(value); err == nil {
			st.SignalDBM = dbm
		}
	case "keyid":
		st.PSKID = value
	case "vlan_id":
		if vid, err := strconv.ParseUint(value, 10, 32); err == nil {
			st.VLANID = uint(vid)
		}
	case "AKMSuiteSelector":
		switch strings.ToLower(value) {
		case akmSelectorPSK:
			st.NegotiatedAKM = "wpa2-psk"
		case akmSelectorSAE:
			st.NegotiatedAKM = "wpa3-sae"
		}
	}
}
