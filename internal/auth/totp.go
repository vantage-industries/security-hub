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

const (
	totpPeriod        = 30
	totpDigits        = otp.DigitsSix
	totpAlgo          = otp.AlgorithmSHA1
	totpSkew          = 1 // accept the neighbouring step either side
	totpIssuer        = "SecurityHub"
	recoveryLen       = 10
	RecoveryCodeCount = 10
)

var (
	ErrTOTPInvalid  = errors.New("invalid totp code")
	ErrTOTPReplayed = errors.New("totp code already used")
	ErrTOTPSecret   = errors.New("totp secret could not be decrypted")
	ErrTOTPStore    = errors.New("totp replay store is unavailable")
)

type ClockSkewError struct {
	Offset time.Duration
}

func (e ClockSkewError) Error() string {
	return fmt.Sprintf("totp code valid only at a clock offset of %s", e.Offset)
}

func (e ClockSkewError) Is(target error) bool { return target == ErrTOTPInvalid }

type TOTPManager struct {
	secrets system.SecretProvider
}

func NewTOTPManager(secrets system.SecretProvider) *TOTPManager {
	return &TOTPManager{secrets: secrets}
}

type Enrolment struct {
	Secret          string // base32, for manual entry
	OTPAuthURI      string // otpauth:// URI for the QR code
	EncryptedSecret string // what the caller stores
}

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

func (m *TOTPManager) Verify(ctx context.Context, db *gorm.DB, userID, encryptedSecret, code string) error {
	secret, err := m.Decrypt(ctx, encryptedSecret)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrTOTPSecret, err)
	}

	now := time.Now().UTC()
	step, ok := m.matchStep(secret, code, now)
	if !ok {
		if offset, skewed := m.probeSkew(secret, code, now); skewed {
			return ClockSkewError{Offset: offset}
		}
		return ErrTOTPInvalid
	}

	usage := models.TOTPUsage{UserID: userID, Step: step, UsedAt: now}
	if err := db.Create(&usage).Error; err != nil {
		if spent(db, userID, step) {
			return ErrTOTPReplayed
		}
		return fmt.Errorf("%w: %v", ErrTOTPStore, err)
	}

	cutoff := now.Unix()/totpPeriod - (totpSkew + 1)
	db.Where("user_id = ? AND step < ?", userID, cutoff).Delete(&models.TOTPUsage{})

	return nil
}

const skewProbeSteps = 240

func spent(db *gorm.DB, userID string, step int64) bool {
	var count int64
	if err := db.Model(&models.TOTPUsage{}).
		Where("user_id = ? AND step = ?", userID, step).Count(&count).Error; err != nil {
		return false
	}
	return count > 0
}

func (m *TOTPManager) probeSkew(secret, code string, now time.Time) (time.Duration, bool) {
	for offset := -skewProbeSteps; offset <= skewProbeSteps; offset++ {
		if offset >= -totpSkew && offset <= totpSkew {
			continue
		}
		at := now.Add(time.Duration(offset) * totpPeriod * time.Second)
		valid, err := totp.ValidateCustom(code, secret, at, totp.ValidateOpts{
			Period:    totpPeriod,
			Skew:      0,
			Digits:    totpDigits,
			Algorithm: totpAlgo,
		})
		if err == nil && valid {
			return time.Duration(offset) * totpPeriod * time.Second, true
		}
	}
	return 0, false
}

func (m *TOTPManager) matchStep(secret, code string, now time.Time) (int64, bool) {
	for offset := -totpSkew; offset <= totpSkew; offset++ {
		at := now.Add(time.Duration(offset) * totpPeriod * time.Second)
		valid, err := totp.ValidateCustom(code, secret, at, totp.ValidateOpts{
			Period:    totpPeriod,
			Skew:      0,
			Digits:    totpDigits,
			Algorithm: totpAlgo,
		})
		if err == nil && valid {
			return at.Unix() / totpPeriod, true
		}
	}
	return 0, false
}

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
