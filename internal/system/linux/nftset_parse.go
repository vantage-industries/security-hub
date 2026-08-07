package linux

import (
	"encoding/json"
	"fmt"
	"security-hub/internal/system"
	"time"
)

// WindowSetSuffix turns a VLAN's machine name into the nft set that holds its timed internet
// grants. The deployed ruleset declares quarantine_window, cam_window and iot_window, so the
// naming rule is the VLAN name plus this suffix; a segment whose set is absent simply has no
// window feature, which the caller reports rather than papering over.
const WindowSetSuffix = "_window"

func WindowSetName(vlanName string) string { return vlanName + WindowSetSuffix }

// nftSetDump is the shape of `nft -j list set <family> <table> <set>`. Only the fields the
// window reader needs are declared; nft emits a great deal more per element and the rest is
// deliberately ignored rather than modelled.
type nftSetDump struct {
	Nftables []struct {
		Set *struct {
			Name  string            `json:"name"`
			Elem  []json.RawMessage `json:"elem"`
			Table string            `json:"table"`
		} `json:"set"`
	} `json:"nftables"`
}

// nftElem is one set member. nft renders a plain member as a bare string and a member carrying
// properties as {"elem": {"val": ..., "timeout": N, "expires": N}}, so both shapes have to be
// tried.
type nftElem struct {
	Elem *struct {
		Val     json.RawMessage `json:"val"`
		Timeout *int64          `json:"timeout"` // configured lifetime, seconds
		Expires *int64          `json:"expires"` // seconds REMAINING, which is what an operator cares about
	} `json:"elem"`
}

// ParseNftSetElements extracts the members of a set from `nft -j list set` output.
//
// The remaining lifetime comes from "expires" when nft reports it and falls back to "timeout"
// otherwise: "timeout" is the configured duration, so using it for a member that has already
// been sitting in the set would report a window as longer than it is. A member with neither is
// returned with a zero ExpiresAt — every element of a window set is supposed to expire, and a
// permanent one is a bug in whatever wrote it, worth surfacing rather than hiding.
func ParseNftSetElements(raw []byte, vid uint, now time.Time) ([]system.Window, error) {
	var dump nftSetDump
	if err := json.Unmarshal(raw, &dump); err != nil {
		return nil, fmt.Errorf("parse nft set json: %w", err)
	}

	windows := make([]system.Window, 0)
	for _, node := range dump.Nftables {
		if node.Set == nil {
			continue
		}
		for _, rawElem := range node.Set.Elem {
			// A bare string member: no timeout, no expiry.
			var plain string
			if err := json.Unmarshal(rawElem, &plain); err == nil {
				windows = append(windows, system.Window{VLANID: vid, IPAddress: plain})
				continue
			}

			var elem nftElem
			if err := json.Unmarshal(rawElem, &elem); err != nil || elem.Elem == nil {
				continue // a shape this reader does not model; skip rather than guess
			}
			ip, ok := decodeElemValue(elem.Elem.Val)
			if !ok {
				continue
			}

			w := system.Window{VLANID: vid, IPAddress: ip}
			switch {
			case elem.Elem.Expires != nil:
				w.ExpiresAt = now.Add(time.Duration(*elem.Elem.Expires) * time.Second)
			case elem.Elem.Timeout != nil:
				w.ExpiresAt = now.Add(time.Duration(*elem.Elem.Timeout) * time.Second)
			}
			windows = append(windows, w)
		}
	}
	return windows, nil
}

// decodeElemValue reads a member's address, which nft renders as a bare string for a plain
// address and as {"prefix": ...} or similar for anything else. Only the plain form is a window
// grant; the rest are not addresses this reader can report.
func decodeElemValue(raw json.RawMessage) (string, bool) {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s, true
	}
	return "", false
}
