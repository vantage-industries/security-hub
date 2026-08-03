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
		if err := seedNonProfileRules(tx); err != nil {
			return err
		}

		slog.Info("materialised seed firewall rules", "profile_rules", total)
		return nil
	})
}
