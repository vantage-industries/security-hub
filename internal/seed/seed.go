// Package seed populates a fresh database with the reference dataset from CLAUDE.md 9.
//
// It is idempotent and runs at startup when the database is empty. Nothing here creates a user:
// the first run must go through /setup/bootstrap, because shipping a default account is the
// weakness this product exists to argue against (CLAUDE.md 9, 14).
package seed

import (
	"context"
	"fmt"
	"log/slog"

	"gorm.io/gorm"

	"security-hub/internal/database"
	"security-hub/internal/models"
	"security-hub/internal/service"
)

// Run seeds the database if it has not been seeded already.
//
// Emptiness is judged by the VLAN table rather than a marker row: VLANs are the root of the
// topology and everything else references them, so if they are present the seed has run.
func Run(ctx context.Context, db *gorm.DB) error {
	var vlanCount int64
	if err := db.Model(&models.VLAN{}).Count(&vlanCount).Error; err != nil {
		return fmt.Errorf("count vlans: %w", err)
	}
	if vlanCount > 0 {
		return nil
	}

	slog.Info("seeding reference data")

	return database.Tx(ctx, db, func(txCtx context.Context, tx *gorm.DB) error {
		// Order matters. devices.vlan_id carries a real foreign key once foreign_keys(1) is on, and
		// vlans references policy_profiles, so profiles precede VLANs precede devices
		// (DECISIONS.md A7).
		profiles, err := seedPolicyProfiles(tx)
		if err != nil {
			return err
		}
		if err := seedVLANs(tx, profiles); err != nil {
			return err
		}
		if err := seedOUIVendors(tx); err != nil {
			return err
		}
		if err := seedWiFiSettings(tx); err != nil {
			return err
		}

		devices, err := seedDevices(tx)
		if err != nil {
			return err
		}
		if err := seedAlerts(tx, devices); err != nil {
			return err
		}
		if err := seedDNSDomains(tx, devices); err != nil {
			return err
		}
		return nil
	})
}

// MaterializeSeedRules populates firewall_rules from the seeded profiles.
//
// It runs after Run and outside its transaction, and it calls the same materialisation service the
// reclassification flow uses rather than hand-writing rows (DECISIONS.md A33). That is what proves
// CLAUDE.md 8's "do not duplicate this logic" — if the seed wrote its own rules, the two paths
// could diverge and nobody would notice until a device moved.
func MaterializeSeedRules(ctx context.Context, db *gorm.DB) error {
	var existing int64
	if err := db.Model(&models.FirewallRule{}).Count(&existing).Error; err != nil {
		return fmt.Errorf("count firewall rules: %w", err)
	}
	if existing > 0 {
		return nil
	}

	return database.Tx(ctx, db, func(txCtx context.Context, tx *gorm.DB) error {
		var vlans []models.VLAN
		if err := tx.Where("is_deployed = ?", true).Order("vid ASC").Find(&vlans).Error; err != nil {
			return fmt.Errorf("load deployed vlans: %w", err)
		}

		total := 0
		for _, vlan := range vlans {
			count, err := service.MaterializeVLANRules(txCtx, tx, vlan.VID)
			if err != nil {
				return err
			}
			total += count
		}

		// A handful of non-profile rules, so GET /firewall/deviations has something to report and
		// the three categories are exercised rather than trivially empty.
		if err := seedNonProfileRules(tx); err != nil {
			return err
		}

		slog.Info("materialised seed firewall rules", "profile_rules", total)
		return nil
	})
}
