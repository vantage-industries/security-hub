package auth

import (
	_ "embed"
	"errors"
	"fmt"
	"strings"
	"sync"
	"unicode/utf8"
)

// Password policy per CLAUDE.md 6.2: minimum 12 characters, maximum 256, and no composition rules.
//
// The absence of composition rules is the deliberate part. Requiring an uppercase letter, a digit
// and a symbol reliably produces "Password1!" — it constrains the search space far more than it
// expands it. Length is what actually costs an attacker, so length is what is enforced, with a
// common-password list to catch the handful of choices that are weak at any length.
//
// The maximum exists to bound hashing cost: Argon2id at 19 MiB is cheap per attempt, but an
// unbounded input is a free amplification vector on an unauthenticated endpoint.

//go:embed common_passwords.txt
var commonPasswordList string

var (
	commonOnce      sync.Once
	commonPasswords map[string]struct{}
)

// ErrWeakPassword is returned for any policy violation. The message is safe to display.
var ErrWeakPassword = errors.New("password does not meet the policy")

// PasswordPolicy is the machine-readable policy, served by GET /auth/password-policy so the client
// can preview the rules. It is advisory only — the server always re-checks (CLAUDE.md 6.2).
type PasswordPolicy struct {
	MinLength            int  `json:"min_length"`
	MaxLength            int  `json:"max_length"`
	RejectCommon         bool `json:"reject_common_passwords"`
	RequireMixedCase     bool `json:"require_mixed_case"`
	RequireDigit         bool `json:"require_digit"`
	RequireSymbol        bool `json:"require_symbol"`
	CommonPasswordsCount int  `json:"common_passwords_count"`
}

// PolicyFor builds the policy description from configuration.
func PolicyFor(minLength, maxLength int) PasswordPolicy {
	return PasswordPolicy{
		MinLength:    minLength,
		MaxLength:    maxLength,
		RejectCommon: true,
		// Explicitly false, and surfaced so the UI does not invent rules the server will not
		// enforce.
		RequireMixedCase:     false,
		RequireDigit:         false,
		RequireSymbol:        false,
		CommonPasswordsCount: len(loadCommonPasswords()),
	}
}

// ValidatePassword enforces the policy server-side.
//
// Length is counted in runes, not bytes: a passphrase of twelve non-ASCII characters is twelve
// characters, and counting bytes would let it pass a check it should fail — or fail one it should
// pass — depending purely on encoding.
func ValidatePassword(password string, minLength, maxLength int) error {
	length := utf8.RuneCountInString(password)
	if length < minLength {
		return fmt.Errorf("%w: must be at least %d characters", ErrWeakPassword, minLength)
	}
	if length > maxLength {
		return fmt.Errorf("%w: must be at most %d characters", ErrWeakPassword, maxLength)
	}
	if IsCommonPassword(password) {
		return fmt.Errorf("%w: this password is among the most commonly used", ErrWeakPassword)
	}
	return nil
}

// IsCommonPassword reports whether the password is on the embedded list.
//
// Comparison is case-insensitive: "PASSWORD" is no stronger than "password", and an attacker's
// wordlist is case-mangled anyway.
func IsCommonPassword(password string) bool {
	list := loadCommonPasswords()
	_, found := list[strings.ToLower(strings.TrimSpace(password))]
	return found
}

func loadCommonPasswords() map[string]struct{} {
	commonOnce.Do(func() {
		commonPasswords = make(map[string]struct{})
		for _, line := range strings.Split(commonPasswordList, "\n") {
			entry := strings.ToLower(strings.TrimSpace(line))
			if entry == "" || strings.HasPrefix(entry, "#") {
				continue
			}
			commonPasswords[entry] = struct{}{}
		}
	})
	return commonPasswords
}
