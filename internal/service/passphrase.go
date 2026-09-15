package service

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strings"
	"unicode"

	"security-hub/internal/auth"
	"security-hub/internal/models"
)

const passphraseAlphabet = "23456789abcdefghjkmnpqrstuvwxyz"

const (
	MinPassphraseLength = 8
	MaxPassphraseLength = 63
)

const DefaultDevicePSKLength = 12

var (
	ErrPassphraseLength     = errors.New("passphrase length is outside what WPA accepts")
	ErrPassphraseCharset    = errors.New("passphrase contains a character WPA cannot carry")
	ErrPassphraseCommon     = errors.New("passphrase is one of the most commonly used passwords")
	ErrPassphraseSurrounded = errors.New("passphrase begins or ends with whitespace")
	ErrPassphraseEntropy    = errors.New("passphrase length is too short for the configured minimum entropy")
)

func GeneratePassphrase(length int) (string, error) {
	if length < MinPassphraseLength || length > MaxPassphraseLength {
		return "", fmt.Errorf("%w: %d is not within %d..%d",
			ErrPassphraseLength, length, MinPassphraseLength, MaxPassphraseLength)
	}

	var b strings.Builder
	b.Grow(length)
	size := big.NewInt(int64(len(passphraseAlphabet)))
	for range length {
		n, err := rand.Int(rand.Reader, size)
		if err != nil {
			return "", fmt.Errorf("generate passphrase: %w", err)
		}
		b.WriteByte(passphraseAlphabet[n.Int64()])
	}
	return b.String(), nil
}

func PassphraseEntropyBits(length int) int {
	if length <= 0 {
		return 0
	}
	return int(math.Floor(float64(length) * math.Log2(float64(len(passphraseAlphabet)))))
}

func DevicePSKLength(settings models.WiFiSettings) int {
	if settings.DevicePSKLength < MinPassphraseLength || settings.DevicePSKLength > MaxPassphraseLength {
		return DefaultDevicePSKLength
	}
	return settings.DevicePSKLength
}

func ValidateDevicePassphrase(psk string) error {
	if len(psk) < MinPassphraseLength || len(psk) > MaxPassphraseLength {
		return fmt.Errorf("%w: %d characters, must be %d..%d",
			ErrPassphraseLength, len(psk), MinPassphraseLength, MaxPassphraseLength)
	}
	for _, r := range psk {
		if r < 32 || r > 126 {
			return ErrPassphraseCharset
		}
	}
	if strings.TrimFunc(psk, unicode.IsSpace) != psk {
		return ErrPassphraseSurrounded
	}
	if auth.IsCommonPassword(psk) {
		return ErrPassphraseCommon
	}
	return nil
}

func ValidateDevicePSKLength(length, minEntropyBits int) error {
	if length < MinPassphraseLength || length > MaxPassphraseLength {
		return fmt.Errorf("%w: %d is not within %d..%d",
			ErrPassphraseLength, length, MinPassphraseLength, MaxPassphraseLength)
	}
	if bits := PassphraseEntropyBits(length); bits < minEntropyBits {
		return fmt.Errorf("%w: %d characters give %d bits, below the configured minimum of %d",
			ErrPassphraseEntropy, length, bits, minEntropyBits)
	}
	return nil
}
