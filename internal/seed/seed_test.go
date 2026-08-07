package seed_test

import (
	"context"
	"path/filepath"
	"testing"

	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"security-hub/internal/database"
	"security-hub/internal/models"
	"security-hub/internal/seed"
)

func seededDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := database.Open(filepath.Join(t.TempDir(), "seed.db"), logger.Discard)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = database.Close(db) })
	if err := database.Migrate(db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if err := seed.Run(context.Background(), db); err != nil {
		t.Fatalf("seed: %v", err)
	}
	return db
}

// TestSeededFalseFlagsSurvive pins a defect that was invisible from a code read: GORM substitutes a
// column's `default:` for any zero-valued Go field while building the INSERT, so every `false` the
// seed writes into a column declared `default:true` was silently stored as true. The retired device
// came back active — leaving the history view empty — and the two segments that deliberately allow
// device-to-device traffic came back isolated.
//
// Asserting on the stored rows rather than on the structs is the point: the structs were right.
func TestSeededFalseFlagsSurvive(t *testing.T) {
	db := seededDB(t)

	t.Run("the retired device is inactive", func(t *testing.T) {
		var inactive int64
		if err := db.Model(&models.Device{}).Where("is_active = ?", false).Count(&inactive).Error; err != nil {
			t.Fatalf("count: %v", err)
		}
		if inactive != 1 {
			t.Errorf("%d inactive devices, want exactly 1 for the history view", inactive)
		}
	})

	t.Run("trusted and services allow device-to-device traffic", func(t *testing.T) {
		for _, vid := range []uint{models.VLANTrusted, models.VLANServices} {
			var vlan models.VLAN
			if err := db.First(&vlan, "vid = ?", vid).Error; err != nil {
				t.Fatalf("load vlan %d: %v", vid, err)
			}
			if vlan.ClientIsolation {
				t.Errorf("vlan %d (%s) has client isolation on; the seed asks for it off",
					vid, vlan.Name)
			}
		}
	})

	t.Run("every other segment stays isolated", func(t *testing.T) {
		for _, vid := range []uint{
			models.VLANQuarantine, models.VLANGuest, models.VLANCloudNative,
			models.VLANCam, models.VLANIoT, models.VLANManagement,
		} {
			var vlan models.VLAN
			if err := db.First(&vlan, "vid = ?", vid).Error; err != nil {
				t.Fatalf("load vlan %d: %v", vid, err)
			}
			if !vlan.ClientIsolation {
				t.Errorf("vlan %d (%s) lost its client isolation", vid, vlan.Name)
			}
		}
	})

	t.Run("the reserved segment is not deployed", func(t *testing.T) {
		var vlan models.VLAN
		if err := db.First(&vlan, "vid = ?", models.VLANManagement).Error; err != nil {
			t.Fatalf("load vlan: %v", err)
		}
		if vlan.IsDeployed {
			t.Error("vlan 99 is marked deployed; it is reserved")
		}
	})
}

// TestSeedIsIdempotent: Run is called on every boot and must not duplicate anything.
func TestSeedIsIdempotent(t *testing.T) {
	db := seededDB(t)

	var before int64
	db.Model(&models.Device{}).Count(&before)

	if err := seed.Run(context.Background(), db); err != nil {
		t.Fatalf("second run: %v", err)
	}

	var after int64
	db.Model(&models.Device{}).Count(&after)
	if before != after {
		t.Errorf("device count went from %d to %d on a second seed run", before, after)
	}
}

// TestBackfillFillsExistingSegments covers the field-upgrade case: a database written before
// VLAN carried an interface name. The seed only runs on an empty database, so without a
// backfill those rows would stay empty — and the consequences are silent, not loud: the
// renderer falls back to subnet matching, which a device can spoof, and the IDS queue rules
// disappear from the ruleset while every chain still reads as correct.
func TestBackfillFillsExistingSegments(t *testing.T) {
	db := seededDB(t)
	// Simulate the pre-upgrade state.
	if err := db.Model(&models.VLAN{}).Where("1 = 1").
		Updates(map[string]any{"interface_name": "", "ids_inspected": false}).Error; err != nil {
		t.Fatalf("clear topology: %v", err)
	}

	if err := seed.BackfillVLANTopology(context.Background(), db); err != nil {
		t.Fatalf("BackfillVLANTopology: %v", err)
	}

	var iot, guest, management models.VLAN
	db.First(&iot, "vid = ?", models.VLANIoT)
	db.First(&guest, "vid = ?", models.VLANGuest)
	db.First(&management, "vid = ?", models.VLANManagement)

	if iot.InterfaceName != "br-vlan50" || !iot.IDSInspected {
		t.Errorf("iot = %q inspected=%v, want br-vlan50 inspected", iot.InterfaceName, iot.IDSInspected)
	}
	// Guest is a radio, not a tagged VLAN.
	if guest.InterfaceName != "wlan0" {
		t.Errorf("guest = %q, want wlan0", guest.InterfaceName)
	}
	// The reserved segment is realised nowhere in the kernel and must stay empty.
	if management.InterfaceName != "" {
		t.Errorf("management = %q, want no interface", management.InterfaceName)
	}
}

// The backfill repairs an absence; it must not overwrite a deliberate choice.
func TestBackfillLeavesOperatorChangesAlone(t *testing.T) {
	db := seededDB(t)
	if err := db.Model(&models.VLAN{}).Where("vid = ?", models.VLANIoT).
		Update("interface_name", "br-custom").Error; err != nil {
		t.Fatalf("rename interface: %v", err)
	}

	if err := seed.BackfillVLANTopology(context.Background(), db); err != nil {
		t.Fatalf("BackfillVLANTopology: %v", err)
	}

	var iot models.VLAN
	db.First(&iot, "vid = ?", models.VLANIoT)
	if iot.InterfaceName != "br-custom" {
		t.Errorf("interface = %q; the backfill overwrote an operator's rename", iot.InterfaceName)
	}
}
