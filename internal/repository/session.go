package repository

import (
	"time"

	"gorm.io/gorm"

	"security-hub/internal/models"
)

func CreateSession(db *gorm.DB, session *models.Session) error {
	return translate(db.Create(session).Error)
}

func GetSessionByTokenHash(db *gorm.DB, tokenHash string) (models.Session, error) {
	var s models.Session
	err := db.Where("token_hash = ?", tokenHash).First(&s).Error
	return s, translate(err)
}

func GetSession(db *gorm.DB, id string) (models.Session, error) {
	var s models.Session
	err := db.First(&s, "id = ?", id).Error
	return s, translate(err)
}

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

func RevokeAllForUser(db *gorm.DB, userID, exceptSessionID, reason string) error {
	q := db.Model(&models.Session{}).Where("user_id = ? AND revoked_at IS NULL", userID)
	if exceptSessionID != "" {
		q = q.Where("id <> ?", exceptSessionID)
	}
	return translate(q.Updates(map[string]any{"revoked_at": time.Now().UTC(), "revoked_reason": reason}).Error)
}

func DeleteExpired(db *gorm.DB, before time.Time) (int64, error) {
	res := db.Where("absolute_expires_at < ?", before).Delete(&models.Session{})
	if res.Error != nil {
		return 0, translate(res.Error)
	}
	return res.RowsAffected, nil
}
