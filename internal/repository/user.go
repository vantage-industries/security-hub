package repository

import (
	"fmt"
	"strings"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"security-hub/internal/models"
)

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

func GetUser(db *gorm.DB, id string) (models.User, error) {
	var u models.User
	err := db.First(&u, "id = ?", id).Error
	return u, translate(err)
}

func GetUserByUsername(db *gorm.DB, username string) (models.User, error) {
	var u models.User
	err := db.Where("username = ?", strings.ToLower(username)).First(&u).Error
	return u, translate(err)
}

func CreateUser(db *gorm.DB, user *models.User) error {
	return translate(db.Create(user).Error)
}

func UpdateUser(db *gorm.DB, user *models.User) error {
	return translate(db.Save(user).Error)
}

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

func CountActiveOwners(db *gorm.DB) (int64, error) {
	scope := func(db *gorm.DB) *gorm.DB {
		return db.Where("role = ? AND status = ?", models.RoleOwner, models.UserActive)
	}
	return Count(db, &models.User{}, scope)
}

func CountUsers(db *gorm.DB) (int64, error) {
	return Count(db, &models.User{})
}
