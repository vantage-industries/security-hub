package linux

import (
	"fmt"
	"sort"
	"strings"
)

// PSKEntry is one line of a hostapd wpa_psk_file: a passphrase, the VLAN it steers its station
// into, and the identifier the API knows it by.
type PSKEntry struct {
	PSKID      string
	VLANID     uint
	Passphrase string
}

// wildcardMAC lets any station authenticate with the passphrase. Binding an entry to a MAC
// would undo the point of the whole design: identity is anchored to the PSK precisely because
// MAC randomisation makes the address untrustworthy.
const wildcardMAC = "00:00:00:00:00:00"

// RenderPSKFile produces the contents of a hostapd wpa_psk_file.
//
// Each line is `vlanid=<vid> keyid=<id> <mac> <passphrase>`. hostapd reads keyid back on
// association, which is what lets the API tell which device connected, and vlanid is what
// dynamic_vlan=2 acts on to place the station in its segment.
//
// The file is rendered whole rather than appended to, so revocation is the absence of a line
// rather than an edit, and the file cannot accumulate entries for devices that no longer exist.
//
// A passphrase carrying a newline would inject an arbitrary extra entry — a device granted a
// segment nobody assigned it — so anything unrepresentable is rejected outright rather than
// escaped. WPA also constrains the passphrase to 8..63 printable characters; a value outside
// that is rejected here rather than silently refused by hostapd at load time, which would take
// the whole file with it.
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
	// Sorted so an unchanged set renders byte-identical and the writer can skip the reload.
	sort.Strings(lines)

	var b strings.Builder
	b.WriteString("# Managed by SecurityHub. Rendered from the database; edits are overwritten.\n")
	for _, line := range lines {
		b.WriteString(line)
		b.WriteString("\n")
	}
	return b.String(), nil
}

// ParsePSKFile reads passphrases back out of an existing wpa_psk_file, keyed by keyid.
//
// This file is the *only* place a device's passphrase exists: the database stores the
// identifier and the segment but never the secret, by design. So converging the file means
// reading the secrets back, not re-deriving them — a re-render from the database alone would
// silently lock every device off the network.
//
// Lines that cannot be read are skipped rather than failing the parse. A malformed line means
// one device may need its PSK rotated; refusing the whole file would mean all of them do.
func ParsePSKFile(text string) map[string]string {
	secrets := make(map[string]string)
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// vlanid=<n> keyid=<id> <mac> <passphrase>; the passphrase may contain spaces, so the
		// split is bounded rather than greedy.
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

// validateKeyID rejects anything that would end the field early. keyid is read back as an
// identifier on association, and a space in it would make hostapd parse the remainder as the
// MAC.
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
