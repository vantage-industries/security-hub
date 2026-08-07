package linux

import (
	"fmt"
	"sort"
	"strings"

	"security-hub/internal/models"
	"security-hub/internal/system"
)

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
	if len(out) > 63 {
		out = strings.Trim(out[:63], "-")
	}
	return out
}
