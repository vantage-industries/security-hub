package linux

import (
	"strings"
	"time"

	"security-hub/internal/models"
	"security-hub/internal/system"
)

// ParseResolverLog turns dnsmasq's log into DNS queries and DHCP fingerprints.
//
// Two line families matter, and they are shaped very differently:
//
//	dnsmasq[1234]: query[A] devs.tplinkcloud.com from 192.168.5.42
//	dnsmasq-dhcp[1234]: 3f2a1b0c vendor class: TP-LINK
//	dnsmasq-dhcp[1234]: 3f2a1b0c DHCPDISCOVER(br-vlan5) aa:bb:cc:dd:ee:01
//	dnsmasq-dhcp[1234]: 3f2a1b0c requested options: 1:netmask, 3:router, 6:dns-server
//
// A query carries the client address inline. **A DHCP option line carries neither address nor
// MAC** — only the transaction id it shares with the DHCPDISCOVER/REQUEST that does. So options
// are buffered per transaction and attributed once a line in the same transaction names the MAC,
// which may arrive before or after them.
//
// now anchors the year: syslog timestamps carry no year, so a December log read in January would
// otherwise parse eleven months into the future.
func ParseResolverLog(data []byte, now time.Time) system.ResolverObservations {
	var out system.ResolverObservations

	type pending struct {
		mac     string
		at      time.Time
		options map[string]string // source -> value
	}
	transactions := map[string]*pending{}
	order := []string{}

	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimRight(raw, "\r")
		if line == "" {
			continue
		}

		at, rest, ok := splitSyslogPrefix(line, now)
		if !ok {
			continue
		}

		switch {
		case strings.HasPrefix(rest, "query["):
			if q, ok := parseQueryLine(rest, at); ok {
				out.Queries = append(out.Queries, q)
			}

		case strings.HasPrefix(rest, "dhcp:"):
			xid, body, ok := splitTransaction(strings.TrimSpace(strings.TrimPrefix(rest, "dhcp:")))
			if !ok {
				continue
			}
			tx, seen := transactions[xid]
			if !seen {
				tx = &pending{options: map[string]string{}}
				transactions[xid] = tx
				order = append(order, xid)
			}
			if tx.at.IsZero() {
				tx.at = at
			}
			if source, value, ok := parseOptionLine(body); ok {
				tx.options[source] = mergeOption(source, tx.options[source], value)
				continue
			}
			if mac, ok := parseDHCPMessageMAC(body); ok {
				tx.mac = mac
			}
		}
	}

	for _, xid := range order {
		tx := transactions[xid]
		if tx.mac == "" {
			continue // options with no transaction line naming a client; nothing to attribute to
		}
		for _, source := range []string{models.FingerprintDHCPVendorClass, models.FingerprintDHCPParamList} {
			if value, ok := tx.options[source]; ok {
				out.Fingerprints = append(out.Fingerprints, system.DHCPFingerprint{
					At: tx.at, MAC: tx.mac, Source: source, Value: value,
				})
			}
		}
	}
	return out
}

// splitSyslogPrefix strips "Aug 10 20:15:03 host dnsmasq[1234]: " and returns the timestamp plus
// the remainder, with "dnsmasq-dhcp" rewritten to a "dhcp:" marker so the caller can branch on
// one token instead of re-parsing the tag.
func splitSyslogPrefix(line string, now time.Time) (time.Time, string, bool) {
	const stamp = "Jan _2 15:04:05"
	if len(line) < len(stamp) {
		return time.Time{}, "", false
	}
	at, err := time.Parse(stamp, line[:len(stamp)])
	if err != nil {
		return time.Time{}, "", false
	}
	loc := now.Location()
	at = time.Date(now.Year(), at.Month(), at.Day(), at.Hour(), at.Minute(), at.Second(), 0, loc).UTC()
	// A log entry cannot be from the future; if it looks like one, it belongs to last year.
	if at.After(now.UTC().Add(24 * time.Hour)) {
		at = at.AddDate(-1, 0, 0)
	}

	rest := line[len(stamp):]
	idx := strings.Index(rest, ": ")
	if idx < 0 {
		return time.Time{}, "", false
	}
	tag := rest[:idx]
	body := strings.TrimSpace(rest[idx+2:])

	switch {
	case strings.Contains(tag, "dnsmasq-dhcp["):
		return at, "dhcp: " + body, true
	case strings.Contains(tag, "dnsmasq["):
		return at, body, true
	default:
		return time.Time{}, "", false
	}
}

// parseQueryLine reads `query[A] devs.tplinkcloud.com from 192.168.5.42`.
func parseQueryLine(rest string, at time.Time) (system.DNSQuery, bool) {
	close := strings.Index(rest, "] ")
	if close < 0 {
		return system.DNSQuery{}, false
	}
	fields := strings.Fields(rest[close+2:])
	if len(fields) < 3 || fields[1] != "from" {
		return system.DNSQuery{}, false
	}
	domain := normalizeDomain(fields[0])
	if domain == "" {
		return system.DNSQuery{}, false
	}
	return system.DNSQuery{At: at, ClientIP: fields[2], Domain: domain}, true
}

// splitTransaction peels the leading transaction id off a dnsmasq-dhcp line.
func splitTransaction(body string) (xid, rest string, ok bool) {
	fields := strings.SplitN(body, " ", 2)
	if len(fields) != 2 || fields[0] == "" {
		return "", "", false
	}
	return fields[0], fields[1], true
}

// parseOptionLine reads `vendor class: TP-LINK` and `requested options: 1:netmask, 3:router`.
func parseOptionLine(body string) (source, value string, ok bool) {
	switch {
	case strings.HasPrefix(body, "vendor class: "):
		return models.FingerprintDHCPVendorClass,
			strings.TrimSpace(strings.TrimPrefix(body, "vendor class: ")), true
	case strings.HasPrefix(body, "requested options: "):
		// Reduced to the option numbers. dnsmasq annotates each with a name it knows, and those
		// names differ between builds — the numeric list is the part that identifies a client
		// implementation and the part that stays comparable across appliances.
		raw := strings.TrimPrefix(body, "requested options: ")
		var nums []string
		for _, opt := range strings.Split(raw, ",") {
			opt = strings.TrimSpace(opt)
			if opt == "" {
				continue
			}
			if colon := strings.Index(opt, ":"); colon >= 0 {
				opt = opt[:colon]
			}
			if isDigits(opt) {
				nums = append(nums, opt)
			}
		}
		if len(nums) == 0 {
			return "", "", false
		}
		return models.FingerprintDHCPParamList, strings.Join(nums, ","), true
	}
	return "", "", false
}

func mergeOption(source, current, chunk string) string {
	if source != models.FingerprintDHCPParamList || current == "" {
		return chunk
	}
	first, _, _ := strings.Cut(chunk, ",")
	for _, opt := range strings.Split(current, ",") {
		if opt == first {
			return chunk
		}
	}
	return current + "," + chunk
}

// parseDHCPMessageMAC reads the MAC off `DHCPDISCOVER(br-vlan5) aa:bb:cc:dd:ee:01` and its
// siblings, which carry an address in between on some message types.
func parseDHCPMessageMAC(body string) (string, bool) {
	if !strings.HasPrefix(body, "DHCP") {
		return "", false
	}
	for _, field := range strings.Fields(body) {
		// Colon-separated form only. NormalizeMAC also strips dots, so a dotted-quad address of
		// the right length — 192.168.100.100 is twelve digits — would otherwise be read as a
		// MAC, and these lines carry an address right next to the one we want.
		if strings.Count(field, ":") != 5 {
			continue
		}
		if mac, err := models.NormalizeMAC(field); err == nil {
			return mac, true
		}
	}
	return "", false
}

func normalizeDomain(d string) string {
	d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
	if d == "" || strings.ContainsAny(d, " \t") {
		return ""
	}
	return d
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// FilterResolverObservations drops anything older than since and caps each list at limit, keeping
// the most recent entries. Separate from the file read so it stays testable off the appliance.
func FilterResolverObservations(obs system.ResolverObservations, since time.Time, limit int) system.ResolverObservations {
	var out system.ResolverObservations
	for _, q := range obs.Queries {
		if !q.At.Before(since) {
			out.Queries = append(out.Queries, q)
		}
	}
	for _, f := range obs.Fingerprints {
		if !f.At.Before(since) {
			out.Fingerprints = append(out.Fingerprints, f)
		}
	}
	if limit > 0 && len(out.Queries) > limit {
		out.Queries = out.Queries[len(out.Queries)-limit:]
	}
	if limit > 0 && len(out.Fingerprints) > limit {
		out.Fingerprints = out.Fingerprints[len(out.Fingerprints)-limit:]
	}
	return out
}
