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

// Argon2id parameters, following the OWASP minimum configuration. It is deliberately tuned for
// constrained hardware and works comfortably on a Raspberry Pi (CLAUDE.md 6.2).
//
// These are the parameters used for *new* hashes. Existing hashes carry their own parameters in
// the PHC string, so they keep verifying after these are raised, and NeedsRehash reports when a
// stored hash should be upgraded on the next successful login.
const (
	argonMemory      uint32 = 19 * 1024 // 19 MiB
	argonIterations  uint32 = 2
	argonParallelism uint8  = 1
	argonSaltLength  uint32 = 16
	argonKeyLength   uint32 = 32
)

// Bounds enforced when *parsing* a stored hash.
//
// A PHC string is data read back from the database, and the memory parameter is an allocation
// instruction. A row edited to say m=4194304 would have the next login attempt try to allocate
// 4 GiB — an out-of-memory denial of service triggered by a value we control on write but not on
// read. Clamping on parse is what makes that unreachable (DECISIONS.md A39).
const (
	maxParseMemory      uint32 = 1 << 20 // 1 GiB, far above anything this product configures
	maxParseIterations  uint32 = 16
	maxParseParallelism uint8  = 16
	maxSaltLength              = 64
	maxKeyLength               = 64
)

// PasswordAlgoArgon2id is the value stored in User.PasswordAlgo.
const PasswordAlgoArgon2id = "argon2id"

var (
	// ErrInvalidHash covers every malformed or unsupported PHC string. It is deliberately one
	// error: a caller must not be able to distinguish "wrong format" from "wrong version" from
	// "bad base64" and learn anything about stored data from the difference.
	ErrInvalidHash = errors.New("invalid password hash")

	// ErrMismatchedPassword means the password did not verify.
	ErrMismatchedPassword = errors.New("password does not match")
)

// argonParams are the parameters recovered from a PHC string.
type argonParams struct {
	memory      uint32
	iterations  uint32
	parallelism uint8
	salt        []byte
	key         []byte
}

// HashPassword derives an Argon2id hash and returns it in PHC string format:
//
//	$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>
//
// Storing the parameters alongside the digest is what lets them be raised later without
// invalidating every existing password (CLAUDE.md 6.2).
func HashPassword(password string) (string, error) {
	salt := make([]byte, argonSaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}

	key := argon2.IDKey([]byte(password), salt, argonIterations, argonMemory, argonParallelism, argonKeyLength)

	// RawStdEncoding — unpadded standard base64, matching the reference implementation. The
	// variant is not cosmetic: a hash written with padding would not verify against a parser
	// expecting none (DECISIONS.md A39).
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		argonMemory, argonIterations, argonParallelism,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	), nil
}

// VerifyPassword checks a password against a PHC string.
//
// It recomputes the digest using the *stored* parameters, not the current constants, so hashes
// written before a parameter change still verify.
//
// Comparison is constant-time. A byte-wise comparison that returned early would leak, through
// timing, how many leading bytes of the digest were correct — which is enough to recover it
// incrementally (CLAUDE.md 6.2).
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

// NeedsRehash reports whether a stored hash was produced with weaker parameters than the current
// ones, so it can be transparently upgraded on the next successful login (CLAUDE.md 6.2).
//
// A hash that cannot be parsed reports true: it must be replaced.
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

// dummyHash is verified against when the supplied username does not exist.
//
// Without it, a login for an unknown user would return without doing ~19 MiB of work, and the
// difference would be plainly measurable — username enumeration by stopwatch, regardless of the
// generic error message. The constant-time floor in the login handler is a second line of defence,
// not a substitute: this keeps the property even if the floor is misconfigured
// (DECISIONS.md A39).
//
// Generated once at package init so the cost matches a real verification exactly.
var dummyHash = func() string {
	h, err := HashPassword("this password authenticates nobody")
	if err != nil {
		// Only reachable if crypto/rand is unavailable, in which case the process cannot do
		// anything security-relevant anyway.
		panic("auth: cannot initialise dummy password hash: " + err.Error())
	}
	return h
}()

// VerifyDummyPassword burns the same work a real verification would, and always fails.
// Call it on the "no such user" path so that path costs what the success path costs.
func VerifyDummyPassword(password string) {
	_ = VerifyPassword(password, dummyHash)
}

// parsePHC decodes a PHC string and validates every field before it is used.
//
// Everything here is treated as untrusted input even though it comes from our own database: the
// threat is a tampered or corrupted row, and the parameters are instructions to allocate memory
// and burn CPU.
func parsePHC(encoded string) (argonParams, error) {
	var p argonParams

	// $argon2id$v=19$m=...,t=...,p=...$salt$hash → ["", "argon2id", "v=19", "m=...", salt, hash]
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

// parseParams reads "m=19456,t=2,p=1" and rejects anything outside the sane bounds.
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

	// Reject rather than silently clamp. Clamping would let a tampered row degrade the work
	// factor to something trivial and still verify; refusing means the account cannot be logged
	// into with a forged hash at all.
	if m == 0 || m > uint64(maxParseMemory) ||
		t == 0 || t > uint64(maxParseIterations) ||
		pp == 0 || pp > uint64(maxParseParallelism) {
		return 0, 0, 0, ErrInvalidHash
	}

	return uint32(m), uint32(t), uint8(pp), nil
}
