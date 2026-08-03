package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	argonMemory      uint32 = 19 * 1024 // 19 MiB
	argonIterations  uint32 = 2
	argonParallelism uint8  = 1
	argonSaltLength  uint32 = 16
	argonKeyLength   uint32 = 32
)

const (
	maxParseMemory      uint32 = 1 << 20
	maxParseIterations  uint32 = 16
	maxParseParallelism uint8  = 16
	maxSaltLength              = 64
	maxKeyLength               = 64
)

const PasswordAlgoArgon2id = "argon2id"

var (
	ErrInvalidHash        = errors.New("invalid password hash")
	ErrMismatchedPassword = errors.New("password does not match")
)

type argonParams struct {
	memory      uint32
	iterations  uint32
	parallelism uint8
	salt        []byte
	key         []byte
}

func HashPassword(password string) (string, error) {
	salt := make([]byte, argonSaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}

	key := argon2.IDKey([]byte(password), salt, argonIterations, argonMemory, argonParallelism, argonKeyLength)

	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		argonMemory, argonIterations, argonParallelism,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	), nil
}

func VerifyPassword(password, encoded string) error {
	params, err := parsePHC(encoded)
	if err != nil {
		return err
	}

	candidate := argon2.IDKey([]byte(password), params.salt,
		params.iterations, params.memory, params.parallelism, uint32(len(params.key)))

	if subtle.ConstantTimeCompare(candidate, params.key) != 1 {
		return ErrMismatchedPassword
	}
	return nil
}

func NeedsRehash(encoded string) bool {
	params, err := parsePHC(encoded)
	if err != nil {
		return true
	}
	return params.memory < argonMemory ||
		params.iterations < argonIterations ||
		params.parallelism < argonParallelism ||
		uint32(len(params.key)) < argonKeyLength
}

var dummyHash = func() string {
	h, err := HashPassword("this password authenticates nobody")
	if err != nil {
		// Only reachable if crypto/rand is unavailable, in which case the process cannot do
		// anything security-relevant anyway.
		panic("auth: cannot initialise dummy password hash: " + err.Error())
	}
	return h
}()

func VerifyDummyPassword(password string) {
	_ = VerifyPassword(password, dummyHash)
}

func parsePHC(encoded string) (argonParams, error) {
	var p argonParams

	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" {
		return p, ErrInvalidHash
	}
	if parts[1] != PasswordAlgoArgon2id {
		// argon2i and argon2d are deliberately not accepted: id is the variant this product
		// writes, and silently verifying another would mask a downgrade.
		return p, ErrInvalidHash
	}

	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return p, ErrInvalidHash
	}

	memory, iterations, parallelism, err := parseParams(parts[3])
	if err != nil {
		return p, err
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) == 0 || len(salt) > maxSaltLength {
		return p, ErrInvalidHash
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(key) == 0 || len(key) > maxKeyLength {
		return p, ErrInvalidHash
	}

	return argonParams{
		memory:      memory,
		iterations:  iterations,
		parallelism: parallelism,
		salt:        salt,
		key:         key,
	}, nil
}

func parseParams(s string) (memory, iterations uint32, parallelism uint8, err error) {
	fields := strings.Split(s, ",")
	if len(fields) != 3 {
		return 0, 0, 0, ErrInvalidHash
	}

	var (
		m, t uint64
		pp   uint64
	)
	for _, field := range fields {
		name, value, ok := strings.Cut(field, "=")
		if !ok {
			return 0, 0, 0, ErrInvalidHash
		}
		n, convErr := strconv.ParseUint(value, 10, 32)
		if convErr != nil {
			return 0, 0, 0, ErrInvalidHash
		}
		switch name {
		case "m":
			m = n
		case "t":
			t = n
		case "p":
			pp = n
		default:
			return 0, 0, 0, ErrInvalidHash
		}
	}

	if m == 0 || m > uint64(maxParseMemory) ||
		t == 0 || t > uint64(maxParseIterations) ||
		pp == 0 || pp > uint64(maxParseParallelism) {
		return 0, 0, 0, ErrInvalidHash
	}

	return uint32(m), uint32(t), uint8(pp), nil
}
