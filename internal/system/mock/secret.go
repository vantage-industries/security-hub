package mock

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"

	"security-hub/internal/system"
)

// keyLength is the size of every derived key: 32 bytes fits AES-256-GCM (TOTP-secret encryption,
// CLAUDE.md 6.2) exactly and gives HMAC-SHA256 (CSRF signing, DECISIONS.md A14) more entropy than
// it strictly needs rather than less.
const keyLength = 32

// SecretProvider is the mock system.SecretProvider (DECISIONS.md A17). It derives every
// per-purpose key from the single configured device key via HKDF-SHA256, using purpose as the
// "info" parameter so distinct purposes are cryptographically independent — compromising the
// CSRF-signing key must not leak anything about the TOTP-encryption key, and vice versa.
type SecretProvider struct {
	deviceKey []byte
}

// NewSecretProvider builds a SecretProvider from the configured device key
// (config.SecretsConfig.DeviceKey). config.Validate already refuses to boot outside development
// with an empty or placeholder key (DECISIONS.md A45); this constructor does not repeat that
// check; an empty key here means the caller skipped Validate, so DeviceKey below reports it.
func NewSecretProvider(deviceKey string) *SecretProvider {
	return &SecretProvider{deviceKey: []byte(deviceKey)}
}

var _ system.SecretProvider = (*SecretProvider)(nil)

// DeviceKey derives a 32-byte key for purpose.
//
// TODO(system): derive from hardware-bound storage — the CPU serial or a TPM if present — instead
// of a config-file secret. This marker exists here and nowhere else precisely so it never has to
// appear in internal/auth, satisfying CLAUDE.md 13.13 (DECISIONS.md A17).
func (p *SecretProvider) DeviceKey(ctx context.Context, purpose string) ([]byte, error) {
	if len(p.deviceKey) == 0 {
		return nil, errors.New("mock secret provider: device key is not configured")
	}
	if purpose == "" {
		return nil, errors.New("mock secret provider: purpose must not be empty")
	}

	// No salt: HKDF treats a nil salt as a zero-filled block of the hash's output length, which is
	// fine here because the device key is already a high-entropy secret, not a low-entropy
	// password. Domain separation between purposes comes entirely from info, which is exactly what
	// distinct purposes require (CLAUDE.md 7).
	reader := hkdf.New(sha256.New, p.deviceKey, nil, []byte(purpose))
	key := make([]byte, keyLength)
	if _, err := io.ReadFull(reader, key); err != nil {
		return nil, fmt.Errorf("derive device key for purpose %q: %w", purpose, err)
	}
	return key, nil
}
