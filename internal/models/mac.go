package models

import (
	"errors"
	"strings"
)

var ErrInvalidMAC = errors.New("invalid MAC address")

func NormalizeMAC(s string) (string, error) {
	var b strings.Builder
	b.Grow(12)

	for _, r := range s {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'f':
			b.WriteRune(r)
		case r >= 'A' && r <= 'F':
			b.WriteRune(r + ('a' - 'A'))
		case r == ':' || r == '-' || r == '.' || r == ' ':
		default:
			return "", ErrInvalidMAC
		}
	}

	if b.Len() != 12 {
		return "", ErrInvalidMAC
	}
	return b.String(), nil
}

// FormatMAC renders a normalised MAC as aa:bb:cc:dd:ee:ff for display. Input must already be
// normalised; anything else is returned unchanged rather than silently mangled.
func FormatMAC(mac string) string {
	if len(mac) != 12 {
		return mac
	}
	var b strings.Builder
	b.Grow(17)
	for i := 0; i < 12; i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(mac[i : i+2])
	}
	return b.String()
}

func IsLocallyAdministered(mac string) bool {
	if len(mac) != 12 {
		return false
	}
	nibble, ok := hexVal(mac[1])
	if !ok {
		return false
	}
	return nibble&0x02 != 0
}

func IsMulticast(mac string) bool {
	if len(mac) != 12 {
		return false
	}
	nibble, ok := hexVal(mac[1])
	if !ok {
		return false
	}
	return nibble&0x01 != 0
}

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	}
	return 0, false
}
