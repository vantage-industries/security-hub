package repository

import (
	"time"

	"gorm.io/gorm"

	"security-hub/internal/models"
)

// CreateSetupToken inserts a freshly minted bootstrap token. The plaintext is never passed in —
// only TokenHash — the same discipline applied to passwords and session tokens (DECISIONS.md A12).
func CreateSetupToken(db *gorm.DB, token *models.SetupToken) error {
	return translate(db.Create(token).Error)
}

// GetSetupTokenByHash looks up a token by the SHA-256 of the value presented to
// POST /setup/bootstrap. Comparison against the caller-supplied value must still use
// subtle.ConstantTimeCompare in internal/auth — this only does the row lookup.
func GetSetupTokenByHash(db *gorm.DB, tokenHash string) (models.SetupToken, error) {
	var t models.SetupToken
	err := db.Where("token_hash = ?", tokenHash).First(&t).Error
	return t, translate(err)
}

// InvalidateUnconsumedSetupTokens expires every not-yet-consumed token by setting ExpiresAt to at.
//
// Called on every boot while the users table is empty, before minting a fresh token
// (DECISIONS.md A12): a token printed to stdout on a boot nobody watched must not remain valid
// forever. ExpiresAt is used rather than ConsumedAt, because "invalidated by a later boot" and
// "actually redeemed at the console" are different facts and only one of them is true here.
func InvalidateUnconsumedSetupTokens(db *gorm.DB, at time.Time) error {
	return translate(db.Model(&models.SetupToken{}).
		Where("consumed_at IS NULL").
		Update("expires_at", at).Error)
}

// ConsumeSetupToken marks a token used, atomically. The WHERE clause — not a separate read-then-
// write — is the concurrency guard: it only succeeds once, and a second caller racing on the same
// token gets ErrNotFound instead of both callers believing they won. The caller runs this inside
// the same transaction as the rest of POST /setup/bootstrap (DECISIONS.md A12).
func ConsumeSetupToken(db *gorm.DB, id uint, at time.Time) error {
	res := db.Model(&models.SetupToken{}).
		Where("id = ? AND consumed_at IS NULL", id).
		Update("consumed_at", at)
	if res.Error != nil {
		return translate(res.Error)
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}
