package system

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
)

const MaxPSKIDLen = 31

func NewPSKID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate psk id: %w", err)
	}
	return "psk-" + hex.EncodeToString(b[:]), nil
}
