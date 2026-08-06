package linux

import (
	"net"
	"strconv"
	"strings"
	"time"

	"security-hub/internal/system"
)

// InternetWindowSet is the ipset holding the timed internet-window grants. Step 6's writers
// create and populate this set and must use this exact name — the reader below only ever dumps
// it, and two spellings would mean reading a set nobody writes to.
const InternetWindowSet = "sh_inet_win"

// ParseIpsetSave converts `ipset save <set>` output into windows. Each member renders as
//
//	add sh_inet_win 192.168.50.101 timeout 1742
//
// where timeout is the seconds REMAINING at dump time, not the configured TTL — so the expiry
// is now plus that value. `create` lines and anything malformed are skipped: the dump is
// kernel-generated, so a line this parser cannot read is noise, not data worth guessing at.
//
// A member without a timeout is kept, with a zero ExpiresAt. Every entry in this set is
// supposed to expire; a non-expiring one is a bug in whatever wrote it, and a zero ExpiresAt
// surfaces that to the operator instead of hiding the entry or inventing an expiry for it.
func ParseIpsetSave(output string, now time.Time) []system.Window {
	windows := make([]system.Window, 0)
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != "add" {
			continue
		}
		ip := fields[2]
		if net.ParseIP(ip) == nil {
			continue
		}

		var expiresAt time.Time
		malformed := false
		for i := 3; i < len(fields); i++ {
			if fields[i] != "timeout" {
				continue
			}
			if i+1 >= len(fields) {
				malformed = true
				break
			}
			seconds, err := strconv.ParseInt(fields[i+1], 10, 64)
			if err != nil || seconds < 0 {
				malformed = true
				break
			}
			expiresAt = now.Add(time.Duration(seconds) * time.Second)
			break
		}
		if malformed {
			continue
		}
		windows = append(windows, system.Window{IPAddress: ip, ExpiresAt: expiresAt})
	}
	return windows
}
