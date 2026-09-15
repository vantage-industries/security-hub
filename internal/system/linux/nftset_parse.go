package linux

import (
	"encoding/json"
	"fmt"
	"security-hub/internal/system"
	"time"
)

const WindowSetSuffix = "_window"

func WindowSetName(vlanName string) string { return vlanName + WindowSetSuffix }

type nftSetDump struct {
	Nftables []struct {
		Set *struct {
			Name  string            `json:"name"`
			Elem  []json.RawMessage `json:"elem"`
			Table string            `json:"table"`
		} `json:"set"`
	} `json:"nftables"`
}

type nftElem struct {
	Elem *struct {
		Val     json.RawMessage `json:"val"`
		Timeout *int64          `json:"timeout"`
		Expires *int64          `json:"expires"`
	} `json:"elem"`
}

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
			var plain string
			if err := json.Unmarshal(rawElem, &plain); err == nil {
				windows = append(windows, system.Window{VLANID: vid, IPAddress: plain})
				continue
			}

			var elem nftElem
			if err := json.Unmarshal(rawElem, &elem); err != nil || elem.Elem == nil {
				continue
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

func decodeElemValue(raw json.RawMessage) (string, bool) {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s, true
	}
	return "", false
}
