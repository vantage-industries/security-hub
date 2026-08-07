package linux

import (
	"fmt"
	"sort"
	"strings"
)

type PSKEntry struct {
	PSKID      string
	VLANID     uint
	Passphrase string
}

const wildcardMAC = "00:00:00:00:00:00"

func RenderPSKFile(entries []PSKEntry) (string, error) {
	lines := make([]string, 0, len(entries))
	for _, e := range entries {
		if err := validatePassphrase(e.Passphrase); err != nil {
			return "", fmt.Errorf("psk %s: %w", e.PSKID, err)
		}
		if err := validateKeyID(e.PSKID); err != nil {
			return "", err
		}
		if e.VLANID == 0 {
			return "", fmt.Errorf("psk %s has no vlan; hostapd would place its station nowhere", e.PSKID)
		}
		lines = append(lines, fmt.Sprintf("vlanid=%d keyid=%s %s %s",
			e.VLANID, e.PSKID, wildcardMAC, e.Passphrase))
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

func ParsePSKFile(text string) map[string]string {
	secrets := make(map[string]string)
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.SplitN(line, " ", 4)
		if len(fields) != 4 {
			continue
		}
		keyid, ok := strings.CutPrefix(fields[1], "keyid=")
		if !ok || keyid == "" {
			continue
		}
		if passphrase := fields[3]; passphrase != "" {
			secrets[keyid] = passphrase
		}
	}
	return secrets
}

func validatePassphrase(p string) error {
	if len(p) < 8 || len(p) > 63 {
		return fmt.Errorf("passphrase must be 8..63 characters, got %d", len(p))
	}
	for _, r := range p {
		if r < 32 || r > 126 {
			return fmt.Errorf("passphrase contains a character WPA cannot carry")
		}
	}
	return nil
}

func validateKeyID(id string) error {
	if id == "" {
		return fmt.Errorf("psk entry has no keyid; the API could not tell which device connected")
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
		default:
			return fmt.Errorf("keyid %q contains a character hostapd would read as a field break", id)
		}
	}
	return nil
}
