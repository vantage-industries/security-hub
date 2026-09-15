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

func RenderBlockedDomains(domains []string) (rendered string, skipped []string) {
	seen := make(map[string]bool, len(domains))
	lines := make([]string, 0, len(domains))
	for _, raw := range domains {
		name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if !validDomainName(name) {
			skipped = append(skipped, raw)
			continue
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		lines = append(lines, "server=/"+name+"/")
	}
	sort.Strings(lines)

	var b strings.Builder
	b.WriteString("# Managed by SecurityHub. Rendered from the database; edits are overwritten.\n")
	for _, line := range lines {
		b.WriteString(line)
		b.WriteString("\n")
	}
	return b.String(), skipped
}

func validDomainName(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				return false
			}
		}
	}
	return true
}
