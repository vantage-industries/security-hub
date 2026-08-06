package mock

import (
	"context"
	"errors"
	"fmt"

	"gorm.io/gorm"

	"security-hub/internal/database"
	"security-hub/internal/models"
	"security-hub/internal/system"
)

// OUIResolver is the mock system.OUIResolver. It performs a real lookup against the database
// rather than returning synthetic data — one of the three genuinely real implementations in this
// package (with FirewallRenderer.Render and HostapdManager.GeneratePSK), and one of the two the
// acceptance criteria single out (with Render).
type OUIResolver struct {
	db *gorm.DB
}

// NewOUIResolver builds an OUIResolver backed by db. The oui_vendors table is expected to be
// populated by the seed; an empty table simply means every lookup misses.
//
// db is only the fallback: every query resolves its handle through database.FromContext, so a
// lookup performed inside a caller's transaction joins it. A read blocks on the single connection
// just as readily as a write, and device onboarding does look up a vendor
// inside the classification transaction.
func NewOUIResolver(db *gorm.DB) *OUIResolver {
	return &OUIResolver{db: db}
}

var _ system.OUIResolver = (*OUIResolver)(nil)

// Lookup normalises mac via models.NormalizeMAC — never with ad-hoc string surgery, per
// Normalisation lives in exactly one place, since the OUI prefix match below slices this exact normal form by character
// offset and a second, slightly different normaliser would silently desync the two.
//
// A locally administered address is randomised by construction and was never assigned an OUI, so
// it short-circuits before any query: reporting a vendor for it would be a fabrication, not a
// lookup. Otherwise this performs a longest-prefix match over oui_vendors in
// models.OUIPrefixLengths order (36 -> 28 -> 24 bits), matching on (prefix, prefix_len) together —
// a 24-bit MA-L block and a 36-bit MA-S assignment nested inside it share their leading
// characters, so prefix alone would be ambiguous and could return the wrong, less specific vendor.
func (r *OUIResolver) Lookup(ctx context.Context, mac string) (vendor string, randomized bool, err error) {
	normalized, err := models.NormalizeMAC(mac)
	if err != nil {
		return "", false, err
	}

	if models.IsLocallyAdministered(normalized) {
		return "", true, nil
	}

	for _, bits := range models.OUIPrefixLengths {
		prefixLen := bits / 4 // hex digits per bit-length: 36->9, 28->7, 24->6
		if prefixLen > len(normalized) {
			continue
		}
		prefix := normalized[:prefixLen]

		var row models.OUIVendor
		err := database.FromContext(ctx, r.db).WithContext(ctx).
			Where("prefix = ? AND prefix_len = ?", prefix, bits).
			First(&row).Error
		switch {
		case err == nil:
			return row.Vendor, false, nil
		case errors.Is(err, gorm.ErrRecordNotFound):
			continue
		default:
			return "", false, fmt.Errorf("oui lookup at %d bits: %w", bits, err)
		}
	}

	// Not found is not an error: most addresses in a home network's OUI space simply are not in
	// the seeded lab vendor list.
	return "", false, nil
}
