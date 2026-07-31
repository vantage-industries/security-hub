package repository

import (
	"time"

	"gorm.io/gorm"

	"security-hub/internal/models"
)

// CreateSession inserts a new server-side session row (CLAUDE.md 6.2). The caller has already
// generated the token and stored only its hash — this function never sees the plaintext.
func CreateSession(db *gorm.DB, session *models.Session) error {
	return translate(db.Create(session).Error)
}

// GetSessionByTokenHash looks a session up by the SHA-256 of its bearer token, the lookup every
// authenticated request performs.
func GetSessionByTokenHash(db *gorm.DB, tokenHash string) (models.Session, error) {
	var s models.Session
	err := db.Where("token_hash = ?", tokenHash).First(&s).Error
	return s, translate(err)
}

// GetSession loads one session by ID, e.g. for DELETE /sessions/:id's ownership check
// (DECISIONS.md A25).
func GetSession(db *gorm.DB, id string) (models.Session, error) {
	var s models.Session
	err := db.First(&s, "id = ?", id).Error
	return s, translate(err)
}

// ListSessionsForUser backs GET /sessions (own) and GET /users/:id/sessions
// (PermSessionReadAll), most recently active first.
func ListSessionsForUser(db *gorm.DB, userID string, limit, offset int) ([]models.Session, int64, error) {
	scope := func(db *gorm.DB) *gorm.DB { return db.Where("user_id = ?", userID) }
	total, err := Count(db, &models.Session{}, scope)
	if err != nil {
		return nil, 0, err
	}
	var items []models.Session
	q := db.Scopes(scope).Order("last_active_at DESC")
	if err := Paginate(q, limit, offset).Find(&items).Error; err != nil {
		return nil, 0, translate(err)
	}
	return items, total, nil
}

// RevokeSession revokes a single session, e.g. logout or DELETE /sessions/:id. Revoking an
// already-revoked or nonexistent session is reported as ErrNotFound rather than a silent no-op.
func RevokeSession(db *gorm.DB, id, reason string) error {
	res := db.Model(&models.Session{}).
		Where("id = ? AND revoked_at IS NULL", id).
		Updates(map[string]any{"revoked_at": time.Now().UTC(), "revoked_reason": reason})
	if res.Error != nil {
		return translate(res.Error)
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

// RevokeAllForUser revokes every unrevoked session belonging to userID except exceptSessionID.
//
// The except parameter is load-bearing, not cosmetic (CLAUDE.md 6.2, 13.8): a password change
// must revoke all *other* sessions of that user while the caller's own session — the one that just
// authenticated the password change — survives. Pass "" to revoke unconditionally, e.g.
// logout-all or an admin-initiated revoke where no session should be spared.
func RevokeAllForUser(db *gorm.DB, userID, exceptSessionID, reason string) error {
	q := db.Model(&models.Session{}).Where("user_id = ? AND revoked_at IS NULL", userID)
	if exceptSessionID != "" {
		q = q.Where("id <> ?", exceptSessionID)
	}
	return translate(q.Updates(map[string]any{"revoked_at": time.Now().UTC(), "revoked_reason": reason}).Error)
}

// DeleteExpired hard-deletes sessions whose absolute timeout has passed, freeing space rather than
// leaving them to accumulate forever. Revoked-but-not-yet-expired sessions are left alone — they
// still carry audit value until their natural expiry.
func DeleteExpired(db *gorm.DB, before time.Time) (int64, error) {
	res := db.Where("absolute_expires_at < ?", before).Delete(&models.Session{})
	if res.Error != nil {
		return 0, translate(res.Error)
	}
	return res.RowsAffected, nil
}
