package repository

import (
	"fmt"
	"strings"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"security-hub/internal/models"
)

// UserFilter narrows GET /users. CLAUDE.md 8 does not enumerate query parameters for this route,
// but Role/Status/Search follow the same shape as every other list endpoint in this package.
type UserFilter struct {
	Role   *models.Role
	Status *models.UserStatus
	Search string // matches Username, FullName or Email
}

func (f UserFilter) apply(db *gorm.DB) *gorm.DB {
	if f.Role != nil {
		db = db.Where("role = ?", *f.Role)
	}
	if f.Status != nil {
		db = db.Where("status = ?", *f.Status)
	}
	if f.Search != "" {
		like := "%" + f.Search + "%"
		db = db.Where("username LIKE ? OR full_name LIKE ? OR email LIKE ?", like, like, like)
	}
	return db
}

// ListUsers returns the page of users matching filter plus the unpaginated total.
func ListUsers(db *gorm.DB, filter UserFilter, limit, offset int) ([]models.User, int64, error) {
	total, err := Count(db, &models.User{}, filter.apply)
	if err != nil {
		return nil, 0, err
	}
	var items []models.User
	q := db.Scopes(filter.apply).Order("username ASC")
	if err := Paginate(q, limit, offset).Find(&items).Error; err != nil {
		return nil, 0, translate(err)
	}
	return items, total, nil
}

// GetUser loads one user by ID.
func GetUser(db *gorm.DB, id string) (models.User, error) {
	var u models.User
	err := db.First(&u, "id = ?", id).Error
	return u, translate(err)
}

// GetUserByUsername looks a user up case-insensitively (CLAUDE.md 6.1). The stored form is
// already lowercase, but the caller may pass whatever case the client submitted, so the lookup
// value is lowercased here rather than trusting every call site to remember.
func GetUserByUsername(db *gorm.DB, username string) (models.User, error) {
	var u models.User
	err := db.Where("username = ?", strings.ToLower(username)).First(&u).Error
	return u, translate(err)
}

// CreateUser inserts a new administrator account.
func CreateUser(db *gorm.DB, user *models.User) error {
	return translate(db.Create(user).Error)
}

// UpdateUser persists a user the caller already loaded and mutated.
func UpdateUser(db *gorm.DB, user *models.User) error {
	return translate(db.Save(user).Error)
}

// SoftDeleteUser removes an administrator account the way DELETE /users/:id must
// (DECISIONS.md A9). Username carries a unique index that survives soft delete, so deletion first
// rewrites it to "<name>#deleted#<uuid>" to free the original for reuse — the audit log keeps the
// original name in its denormalised ActorUsername on every entry this user produced, so nothing is
// actually lost.
func SoftDeleteUser(db *gorm.DB, id string) error {
	var u models.User
	if err := db.First(&u, "id = ?", id).Error; err != nil {
		return translate(err)
	}

	freed := fmt.Sprintf("%s#deleted#%s", u.Username, uuid.NewString())
	if err := db.Model(&models.User{}).Where("id = ?", id).Update("username", freed).Error; err != nil {
		return translate(err)
	}

	return translate(db.Delete(&models.User{}, "id = ?", id).Error)
}

// CountActiveOwners backs the last-owner guard (DECISIONS.md A27): nobody may disable, delete or
// demote the last owner, or the appliance becomes permanently unadministrable. GORM's default
// scope already excludes soft-deleted rows, so this only has to add the role and status
// conditions.
func CountActiveOwners(db *gorm.DB) (int64, error) {
	scope := func(db *gorm.DB) *gorm.DB {
		return db.Where("role = ? AND status = ?", models.RoleOwner, models.UserActive)
	}
	return Count(db, &models.User{}, scope)
}

// CountUsers reports how many administrator accounts exist. An empty result is what triggers the
// first-run setup gate (CLAUDE.md 6.2): every route except /setup/* returns 503 until the first
// owner is bootstrapped.
func CountUsers(db *gorm.DB) (int64, error) {
	return Count(db, &models.User{})
}
