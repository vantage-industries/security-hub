package linux

import (
	"fmt"
	"sort"
	"strings"

	"security-hub/internal/models"
	"security-hub/internal/system"
)

// RenderReservations produces the contents of a dnsmasq `dhcp-hostsfile`.
//
// The format is one reservation per line, `<mac>,<ip>[,<hostname>]` — note that a hostsfile
// carries bare values, unlike a config file, where the same data would be `dhcp-host=...`.
// This distinction matters more than it looks: dnsmasq re-reads a hostsfile on SIGHUP but
// re-reads its config only on restart, and a restart drops every active lease on the appliance.
//
// MACs are formatted with colons because that is the only form dnsmasq accepts; the database
// stores them separator-free. Output is sorted so an unchanged reservation set renders
// byte-identical, which is what lets the caller skip the write and the signal entirely.
func RenderReservations(reservations []system.Reservation) (string, error) {
	lines := make([]string, 0, len(reservations))
	for _, r := range reservations {
		normalized, err := models.NormalizeMAC(r.MAC)
		if err != nil {
			return "", fmt.Errorf("reservation for %q: %w", r.MAC, err)
		}
		mac := models.FormatMAC(normalized)
		if r.IPAddress == "" {
			return "", fmt.Errorf("reservation for %s has no address", mac)
		}

		line := mac + "," + r.IPAddress
		// A hostname is optional and must not contain the separator; dnsmasq would read the
		// remainder as another field and silently mis-assign the reservation.
		if name := sanitiseHostname(r.Hostname); name != "" {
			line += "," + name
		}
		lines = append(lines, line)
	}
	sort.Strings(lines)

	var b strings.Builder
	b.WriteString("# Managed by SecurityHub. Rendered from the database; edits are overwritten.\n")
	for _, line := range lines {
		b.WriteString(line)
		b.WriteString("\n")
	}
	return b.String(), nil
}

// sanitiseHostname strips what dnsmasq cannot accept in a hostsfile field rather than rejecting
// the reservation: a device's display name is user-supplied and may contain anything, and
// losing the address assignment over a stray comma would be a poor trade.
func sanitiseHostname(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-':
			b.WriteRune(r)
		case r == ' ' || r == '_' || r == '.':
			b.WriteRune('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 63 { // one DNS label
		out = strings.Trim(out[:63], "-")
	}
	return out
}
