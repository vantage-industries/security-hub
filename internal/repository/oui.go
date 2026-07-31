package repository

import (
	"errors"

	"gorm.io/gorm"

	"security-hub/internal/models"
)

// LookupOUIVendorByMAC performs the longest-prefix match over oui_vendors (CLAUDE.md 7, 13.12).
//
// It tries models.OUIPrefixLengths in order — 36, 28, 24 bits — and matches on BOTH prefix and
// prefix_len. Matching on prefix alone would be wrong: a 24-bit MA-L block and a 36-bit MA-S
// assignment carved out of it can share the same leading hex characters, so without prefix_len in
// the WHERE clause a query could return the block instead of the more specific assignment (or vice
// versa, depending on row order).
//
// This function only knows how to match rows in the table; it does not decide whether a MAC is
// eligible to be looked up at all. The locally-administered-bit check and MAC normalisation are
// the OUIResolver's job (internal/system/mock/oui.go), a sibling package this agent does not own.
// The mac argument here must already be normalised: 12 lowercase hex characters, no separators
// (models.NormalizeMAC).
func LookupOUIVendorByMAC(db *gorm.DB, mac string) (models.OUIVendor, error) {
	for _, bits := range models.OUIPrefixLengths {
		hexChars := bits / 4
		if len(mac) < hexChars {
			continue
		}

		var v models.OUIVendor
		err := db.Where("prefix = ? AND prefix_len = ?", mac[:hexChars], bits).First(&v).Error
		if err == nil {
			return v, nil
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return models.OUIVendor{}, translate(err)
		}
	}
	return models.OUIVendor{}, ErrNotFound
}

// ListOUIVendors returns the full seeded vendor table, e.g. for an admin/debug view or a seed
// idempotency check.
func ListOUIVendors(db *gorm.DB) ([]models.OUIVendor, int64, error) {
	total, err := Count(db, &models.OUIVendor{})
	if err != nil {
		return nil, 0, err
	}
	var items []models.OUIVendor
	err = db.Order("prefix_len DESC, prefix ASC").Find(&items).Error
	return items, total, translate(err)
}
