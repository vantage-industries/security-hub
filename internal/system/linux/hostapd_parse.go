package linux

import (
	"strconv"
	"strings"
	"time"

	"security-hub/internal/models"
	"security-hub/internal/system"
)

// AKM suite selectors under the IEEE 802.11 OUI 00-0F-AC, as hostapd prints them. Only the two
// suites the appliance actually deploys are mapped; an unrecognised selector leaves
// NegotiatedAKM empty rather than inventing a name for a suite the product never negotiates.
const (
	akmSelectorPSK = "00-0f-ac-2" // WPA2-PSK
	akmSelectorSAE = "00-0f-ac-8" // WPA3-SAE
)

// ParseAllSta parses `hostapd_cli all_sta` output into stations. The format is repeated blocks,
// each opened by a bare MAC address on its own line and followed by key=value lines; anything
// before the first MAC (the "Selected interface" banner) is preamble.
//
// hostapd reports ages, not instants — connected_time in seconds, inactive_msec in
// milliseconds — so the caller supplies now (UTC) and the parser anchors both against it. A
// station without inactive_msec keeps a zero LastActivity; absence of data must not read as
// "active this instant".
//
// Malformed input is never fatal: a block whose header is not a MAC is dropped whole (its
// key=value lines would otherwise attach to the wrong station), and a field that fails to parse
// is dropped alone. Losing one figure from one station must not blank the association table.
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

		// A block header is a bare MAC and nothing else. NormalizeMAC tolerates spaces, so a
		// multi-field line must be rejected before it — otherwise a stray hex-byte list (the
		// shape of a supported_rates value) could masquerade as a station.
		if strings.ContainsAny(line, " \t") {
			continue
		}
		mac, err := models.NormalizeMAC(line)
		if err != nil {
			// An unparseable header orphans the lines that follow it: attaching them to the
			// previous station would corrupt that station's figures.
			current = nil
			continue
		}
		stations = append(stations, system.Station{MAC: mac})
		current = &stations[len(stations)-1]
	}
	return stations
}

// applyStationField folds one key=value line into the station. Unknown keys are ignored —
// all_sta prints far more (aid, capability, RSN statistics) than the Station struct carries.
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
		// The wpa_psk_file key id — the per-device identity anchor. This is what lets the
		// association table join against Device.PSKID instead of a randomisable MAC.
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
