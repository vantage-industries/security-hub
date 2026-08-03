package auth

import (
	_ "embed"
	"errors"
	"fmt"
	"strings"
	"sync"
	"unicode/utf8"
)

//go:embed common_passwords.txt
var commonPasswordList string

var (
	commonOnce      sync.Once
	commonPasswords map[string]struct{}
)

var ErrWeakPassword = errors.New("password does not meet the policy")

type PasswordPolicy struct {
	MinLength            int  `json:"min_length"`
	MaxLength            int  `json:"max_length"`
	RejectCommon         bool `json:"reject_common_passwords"`
	RequireMixedCase     bool `json:"require_mixed_case"`
	RequireDigit         bool `json:"require_digit"`
	RequireSymbol        bool `json:"require_symbol"`
	CommonPasswordsCount int  `json:"common_passwords_count"`
}

func PolicyFor(minLength, maxLength int) PasswordPolicy {
	return PasswordPolicy{
		MinLength:            minLength,
		MaxLength:            maxLength,
		RejectCommon:         true,
		RequireMixedCase:     false,
		RequireDigit:         false,
		RequireSymbol:        false,
		CommonPasswordsCount: len(loadCommonPasswords()),
	}
}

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
