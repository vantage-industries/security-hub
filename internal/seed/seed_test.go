package seed_test

import (
	"context"
	"fmt"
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

// TestMigrateLegacyAddressing covers the field-upgrade case the dry-run gate caught on the
// appliance: a database seeded before the addressing was aligned with the hardware. The
// renderer builds @lan_subnets from these rows, and the masquerade matches against that set, so
// stale subnets mean a ruleset that matches no real traffic — every segment losing its internet
// while the output reads as correct.
func TestMigrateLegacyAddressing(t *testing.T) {
	db := seededDB(t)

	// Wind the database back to the pre-alignment scheme.
	for _, vid := range []uint{models.VLANQuarantine, models.VLANIoT} {
		if err := db.Model(&models.VLAN{}).Where("vid = ?", vid).Updates(map[string]any{
			"subnet_cidr":     fmt.Sprintf("10.0.%d.0/24", vid),
			"gateway_ip":      fmt.Sprintf("10.0.%d.1", vid),
			"dhcp_pool_start": fmt.Sprintf("10.0.%d.10", vid),
			"dhcp_pool_end":   fmt.Sprintf("10.0.%d.99", vid),
		}).Error; err != nil {
			t.Fatalf("wind back vlan %d: %v", vid, err)
		}
	}
	if err := db.Model(&models.IPLease{}).Where("vlan_id = ?", models.VLANIoT).
		Update("ip_address", "10.0.50.11").Error; err != nil {
		t.Fatalf("wind back lease: %v", err)
	}

	if err := seed.MigrateLegacyAddressing(context.Background(), db); err != nil {
		t.Fatalf("MigrateLegacyAddressing: %v", err)
	}

	var iot models.VLAN
	db.First(&iot, "vid = ?", models.VLANIoT)
	if iot.SubnetCIDR != "192.168.50.0/24" {
		t.Errorf("subnet = %q, want 192.168.50.0/24", iot.SubnetCIDR)
	}
	if iot.GatewayIP != "192.168.50.1" {
		t.Errorf("gateway = %q, want 192.168.50.1", iot.GatewayIP)
	}
	if iot.DHCPPoolStart != "192.168.50.10" || iot.DHCPPoolEnd != "192.168.50.99" {
		t.Errorf("pool = %q-%q, want 192.168.50.10-99", iot.DHCPPoolStart, iot.DHCPPoolEnd)
	}

	// Leases must follow, or a device-scoped rule points at an address in a segment that no
	// longer exists.
	var stale int64
	db.Model(&models.IPLease{}).Where("ip_address LIKE ?", "10.0.%").Count(&stale)
	if stale != 0 {
		t.Errorf("%d leases still carry the old scheme", stale)
	}
}

// An exact match with a superseded default is evidence of staleness; anything else is evidence
// of intent, and must survive.
func TestMigrateLegacyAddressingLeavesDeliberateSchemesAlone(t *testing.T) {
	db := seededDB(t)

	if err := db.Model(&models.VLAN{}).Where("vid = ?", models.VLANIoT).Updates(map[string]any{
		"subnet_cidr": "172.16.50.0/24", "gateway_ip": "172.16.50.1",
	}).Error; err != nil {
		t.Fatalf("set a deliberate scheme: %v", err)
	}

	if err := seed.MigrateLegacyAddressing(context.Background(), db); err != nil {
		t.Fatalf("MigrateLegacyAddressing: %v", err)
	}

	var iot models.VLAN
	db.First(&iot, "vid = ?", models.VLANIoT)
	if iot.SubnetCIDR != "172.16.50.0/24" {
		t.Errorf("subnet = %q; the migration overwrote a deliberate scheme", iot.SubnetCIDR)
	}
}

// A freshly seeded database must be able to answer "which interface carries the management
// segment". Startup resolves that to build the rendered input chain's LAN management rule, and
// an unanswerable lookup drops the rule silently — leaving only the out-of-band path, which is
// the one an operator is least likely to notice missing until they need it.
func TestSeededDatabaseResolvesTheManagementInterface(t *testing.T) {
	db := seededDB(t)

	iface, err := database.VLANInterface(db, models.VLANTrusted)
	if err != nil {
		t.Fatalf("VLANInterface on a seeded database: %v", err)
	}
	if iface != "br-vlan10" {
		t.Errorf("interface = %q, want br-vlan10", iface)
	}
}

// TestMigrateOnboardingSSID covers the field-upgrade case for the SSID. The value stopped being
// merely descriptive when POST /devices/enroll started handing it to an installer alongside the
// passphrase: a stale name produces a QR code that scans into a network the appliance does not
// broadcast, which looks exactly like a broken credential.
//
// It also pins the trap that produced this test. GORM's namer turns the field `SSID` into the
// column `ss_id`, so a migration written against `ssid` fails at runtime — on a real appliance,
// during startup, before the API is reachable.
func TestMigrateOnboardingSSID(t *testing.T) {
	db := seededDB(t)

	var settings models.WiFiSettings
	if err := db.First(&settings, models.WiFiSettingsID).Error; err != nil {
		t.Fatalf("load seeded wifi settings: %v", err)
	}
	if settings.SSID != "VantageOS" {
		t.Errorf("the seed writes SSID %q; it must be the network the appliance broadcasts",
			settings.SSID)
	}

	// Every superseded default, oldest first: a database written before the radios were probed
	// carries the first, one written between then and the rename carries the second.
	for _, stale := range []string{"SecurityHub", "VantageOS-Setup"} {
		if err := db.Model(&settings).Update("SSID", stale).Error; err != nil {
			t.Fatalf("wind back ssid to %q: %v", stale, err)
		}

		if err := seed.MigrateOnboardingSSID(context.Background(), db); err != nil {
			t.Fatalf("MigrateOnboardingSSID from %q: %v", stale, err)
		}

		if err := db.First(&settings, models.WiFiSettingsID).Error; err != nil {
			t.Fatalf("reload: %v", err)
		}
		if settings.SSID != "VantageOS" {
			t.Errorf("SSID = %q after migrating from %q, want VantageOS", settings.SSID, stale)
		}
	}
}

// An operator who chose their own SSID keeps it: an exact match with the superseded default is
// evidence of staleness, anything else is evidence of intent.
func TestMigrateOnboardingSSIDLeavesADeliberateNameAlone(t *testing.T) {
	db := seededDB(t)

	var settings models.WiFiSettings
	if err := db.First(&settings, models.WiFiSettingsID).Error; err != nil {
		t.Fatalf("load: %v", err)
	}
	if err := db.Model(&settings).Update("SSID", "Kowalski-Home").Error; err != nil {
		t.Fatalf("set a deliberate ssid: %v", err)
	}

	if err := seed.MigrateOnboardingSSID(context.Background(), db); err != nil {
		t.Fatalf("MigrateOnboardingSSID: %v", err)
	}

	if err := db.First(&settings, models.WiFiSettingsID).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if settings.SSID != "Kowalski-Home" {
		t.Errorf("SSID = %q; the migration overwrote an operator's own name", settings.SSID)
	}
}

// The guest SSID carries no per-device PSK, so a device row in VID 20 describes an identity that
// cannot exist. Seeding one also made GET /wifi/guest/clients hide the very lease it demonstrates,
// since a lease an enrolled device claims is excluded from that list.
func TestSeedPlacesNoDeviceInTheGuestSegment(t *testing.T) {
	db := seededDB(t)

	var devices []models.Device
	if err := db.Where("vlan_id = ?", models.VLANGuest).Find(&devices).Error; err != nil {
		t.Fatalf("load guest devices: %v", err)
	}
	if len(devices) != 0 {
		t.Errorf("%d device(s) seeded into the guest segment", len(devices))
	}

	// The guest alert survives the removal with no device attached: the IDS sees guest traffic it
	// cannot attribute, and dropping the row would have hidden that case from the UI.
	var unattributed int64
	if err := db.Model(&models.Alert{}).Where("device_id IS NULL").Count(&unattributed).Error; err != nil {
		t.Fatalf("count unattributed alerts: %v", err)
	}
	if unattributed == 0 {
		t.Error("no alert is unattributed; the guest-traffic case is not represented")
	}
}
