package auth

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"gorm.io/gorm"

	"security-hub/internal/models"
	"security-hub/internal/system"
)

// TOTP per RFC 6238: SHA-1, 6 digits, 30-second period, plus or minus one step of drift
// (CLAUDE.md 6.2). SHA-1 is not a security weakness here — HMAC-SHA1 is unbroken, and every
// authenticator app supports it while few support anything else.
const (
	totpPeriod  = 30
	totpDigits  = otp.DigitsSix
	totpAlgo    = otp.AlgorithmSHA1
	totpSkew    = 1 // accept the neighbouring step either side
	totpIssuer  = "SecurityHub"
	recoveryLen = 10 // bytes of entropy per recovery code
	// RecoveryCodeCount is how many single-use codes are issued at MFA confirmation.
	RecoveryCodeCount = 10
)

var (
	ErrTOTPInvalid  = errors.New("invalid totp code")
	ErrTOTPReplayed = errors.New("totp code already used")
)

// TOTPManager generates, encrypts and verifies TOTP secrets.
type TOTPManager struct {
	secrets system.SecretProvider
}

func NewTOTPManager(secrets system.SecretProvider) *TOTPManager {
	return &TOTPManager{secrets: secrets}
}

// Enrolment describes a pending MFA setup. The secret is returned to the user exactly once, at
// which point they must prove possession with a live code before MFA becomes active
// (CLAUDE.md 6.2) — a one-phase enrolment would let a user lock themselves out with a secret they
// never successfully scanned.
type Enrolment struct {
	Secret          string // base32, for manual entry
	OTPAuthURI      string // otpauth:// URI for the QR code
	EncryptedSecret string // what the caller stores
}

// Enrol generates a new TOTP secret for a user.
func (m *TOTPManager) Enrol(ctx context.Context, username string) (Enrolment, error) {
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      totpIssuer,
		AccountName: username,
		Period:      totpPeriod,
		Digits:      totpDigits,
		Algorithm:   totpAlgo,
	})
	if err != nil {
		return Enrolment{}, fmt.Errorf("generate totp secret: %w", err)
	}

	encrypted, err := m.Encrypt(ctx, key.Secret())
	if err != nil {
		return Enrolment{}, err
	}

	return Enrolment{
		Secret:          key.Secret(),
		OTPAuthURI:      key.URL(),
		EncryptedSecret: encrypted,
	}, nil
}

// Verify checks a code against an encrypted secret and consumes its time step.
//
// Replay rejection is the reason this takes a database handle. CLAUDE.md 6.2 requires an accepted
// code to be unusable again inside its validity window, and the insert into totp_usages *is* the
// check: the unique index on (user_id, step) turns a replay into a constraint violation, which
// leaves no gap between deciding a code is fresh and recording that it was used
// (DECISIONS.md A11). A check-then-insert would let two concurrent requests both pass.
//
// The stored value is the time step, never the code — the code is a credential, and the step is
// all replay detection needs.
func (m *TOTPManager) Verify(ctx context.Context, db *gorm.DB, userID, encryptedSecret, code string) error {
	secret, err := m.Decrypt(ctx, encryptedSecret)
	if err != nil {
		return err
	}

	now := time.Now().UTC()
	step, ok := m.matchStep(secret, code, now)
	if !ok {
		return ErrTOTPInvalid
	}

	usage := models.TOTPUsage{UserID: userID, Step: step, UsedAt: now}
	if err := db.Create(&usage).Error; err != nil {
		// A unique-constraint violation means this step was already spent.
		return ErrTOTPReplayed
	}

	// Opportunistic pruning: anything older than the drift window can never be replayed.
	cutoff := now.Unix()/totpPeriod - (totpSkew + 1)
	db.Where("user_id = ? AND step < ?", userID, cutoff).Delete(&models.TOTPUsage{})

	return nil
}

// matchStep finds which time step within the drift window the code belongs to.
//
// The step must be identified, not merely validated, because it is what gets recorded as consumed.
// Validating with totp.Validate alone would tell us the code is good but not which step to burn,
// and burning the wrong one would leave the real step replayable.
func (m *TOTPManager) matchStep(secret, code string, now time.Time) (int64, bool) {
	for offset := -totpSkew; offset <= totpSkew; offset++ {
		at := now.Add(time.Duration(offset) * totpPeriod * time.Second)
		valid, err := totp.ValidateCustom(code, secret, at, totp.ValidateOpts{
			Period:    totpPeriod,
			Skew:      0, // exact step: the loop provides the drift window
			Digits:    totpDigits,
			Algorithm: totpAlgo,
		})
		if err == nil && valid {
			return at.Unix() / totpPeriod, true
		}
	}
	return 0, false
}

// Encrypt seals a TOTP secret with AES-256-GCM under a device-local key.
//
// This is the one credential stored reversibly, and only because the protocol needs the plaintext
// at verification time (CLAUDE.md 14). Everything else — passwords, session tokens, recovery
// codes — is hashed.
func (m *TOTPManager) Encrypt(ctx context.Context, secret string) (string, error) {
	gcm, err := m.cipher(ctx)
	if err != nil {
		return "", err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}

	sealed := gcm.Seal(nonce, nonce, []byte(secret), nil)
	return base64.RawStdEncoding.EncodeToString(sealed), nil
}

// Decrypt opens a stored TOTP secret.
func (m *TOTPManager) Decrypt(ctx context.Context, encrypted string) (string, error) {
	gcm, err := m.cipher(ctx)
	if err != nil {
		return "", err
	}

	raw, err := base64.RawStdEncoding.DecodeString(encrypted)
	if err != nil {
		return "", fmt.Errorf("decode totp secret: %w", err)
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("stored totp secret is truncated")
	}

	nonce, ciphertext := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		// GCM authenticates, so this means the ciphertext was altered or the key changed.
		return "", fmt.Errorf("decrypt totp secret: %w", err)
	}
	return string(plain), nil
}

func (m *TOTPManager) cipher(ctx context.Context) (cipher.AEAD, error) {
	key, err := m.secrets.DeviceKey(ctx, system.PurposeTOTPEncryption)
	if err != nil {
		return nil, fmt.Errorf("derive totp key: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("build cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("build gcm: %w", err)
	}
	return gcm, nil
}

// GenerateRecoveryCodes issues single-use offline recovery credentials.
//
// Recovery is deliberately offline: there is no email flow because there may be no internet
// (CLAUDE.md 6.2). The plaintext codes are returned once, for display; only Argon2id hashes are
// stored, with the same parameters as passwords.
func GenerateRecoveryCodes(userID string) (plain []string, records []models.RecoveryCode, err error) {
	now := time.Now().UTC()
	for i := 0; i < RecoveryCodeCount; i++ {
		code, err := GenerateToken(recoveryLen)
		if err != nil {
			return nil, nil, err
		}
		hash, err := HashPassword(code)
		if err != nil {
			return nil, nil, fmt.Errorf("hash recovery code: %w", err)
		}
		plain = append(plain, code)
		records = append(records, models.RecoveryCode{
			UserID: userID, CodeHash: hash, CreatedAt: now,
		})
	}
	return plain, records, nil
}

// ConsumeRecoveryCode finds and burns a matching unused code.
//
// Every stored hash is checked rather than stopping at the first match, because the codes are
// indistinguishable by construction — there is no index to look one up by. The comparison itself is
// constant-time inside VerifyPassword.
func ConsumeRecoveryCode(db *gorm.DB, userID, presented string) error {
	var codes []models.RecoveryCode
	if err := db.Where("user_id = ? AND used_at IS NULL", userID).Find(&codes).Error; err != nil {
		return fmt.Errorf("load recovery codes: %w", err)
	}

	now := time.Now().UTC()
	for _, code := range codes {
		if err := VerifyPassword(presented, code.CodeHash); err == nil {
			res := db.Model(&models.RecoveryCode{}).
				Where("id = ? AND used_at IS NULL", code.ID).
				Update("used_at", now)
			if res.Error != nil {
				return fmt.Errorf("consume recovery code: %w", res.Error)
			}
			if res.RowsAffected == 0 {
				// Another request consumed it between the read and the update.
				return ErrTOTPReplayed
			}
			return nil
		}
	}
	return ErrTOTPInvalid
}
