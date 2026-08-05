package seed

import (
	"fmt"

	"gorm.io/gorm"
)

func forceFalse(tx *gorm.DB, model any, columns ...string) error {
	updates := make(map[string]any, len(columns))
	for _, column := range columns {
		updates[column] = false
	}
	if err := tx.Model(model).Updates(updates).Error; err != nil {
		return fmt.Errorf("force %v to false: %w", columns, err)
	}
	return nil
}
