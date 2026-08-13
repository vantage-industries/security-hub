package seed

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"gorm.io/gorm"

	"security-hub/internal/models"
)

var vlanTopology = map[uint]struct {
	Interface    string
	IDSInspected bool
}{
	models.VLANQuarantine:  {Interface: "br-vlan5"},
	models.VLANTrusted:     {Interface: "br-vlan10"},
	models.VLANGuest:       {Interface: "wlan0"}, // a radio, not a tagged VLAN
	models.VLANCloudNative: {Interface: "br-vlan30"},
	models.VLANCam:         {Interface: "br-vlan40"},
	models.VLANIoT:         {Interface: "br-vlan50", IDSInspected: true},
	models.VLANServices:    {Interface: "br-vlan60"},
}

func BackfillVLANTopology(ctx context.Context, db *gorm.DB) error {
	var vlans []models.VLAN
	if err := db.WithContext(ctx).Where("interface_name = '' OR interface_name IS NULL").
		Find(&vlans).Error; err != nil {
		return fmt.Errorf("load vlans needing topology backfill: %w", err)
	}

	var filled int
	for _, vlan := range vlans {
		topology, ok := vlanTopology[vlan.VID]
		if !ok {
			continue
		}
		updates := map[string]any{"interface_name": topology.Interface}
		if topology.IDSInspected {
			updates["ids_inspected"] = true
		}
		if err := db.WithContext(ctx).Model(&models.VLAN{}).
			Where("vid = ?", vlan.VID).Updates(updates).Error; err != nil {
			return fmt.Errorf("backfill topology for vlan %d: %w", vlan.VID, err)
		}
		filled++
	}

	if filled > 0 {
		slog.InfoContext(ctx, "backfilled kernel interface names onto existing segments",
			"segments", filled)
	}
	return nil
}

const legacyPrefix = "10.0."
const currentPrefix = "192.168."

func MigrateLegacyAddressing(ctx context.Context, db *gorm.DB) error {
	var vlans []models.VLAN
	if err := db.WithContext(ctx).Find(&vlans).Error; err != nil {
		return fmt.Errorf("load vlans for addressing migration: %w", err)
	}

	var migrated int
	for _, vlan := range vlans {
		expected := fmt.Sprintf("%s%d.0/24", legacyPrefix, vlan.VID)
		if vlan.SubnetCIDR != expected {
			continue
		}

		updates := map[string]any{
			"subnet_cidr": rescope(vlan.SubnetCIDR),
			"gateway_ip":  rescope(vlan.GatewayIP),
		}
		if vlan.DHCPPoolStart != "" {
			updates["dhcp_pool_start"] = rescope(vlan.DHCPPoolStart)
		}
		if vlan.DHCPPoolEnd != "" {
			updates["dhcp_pool_end"] = rescope(vlan.DHCPPoolEnd)
		}
		if err := db.WithContext(ctx).Model(&models.VLAN{}).
			Where("vid = ?", vlan.VID).Updates(updates).Error; err != nil {
			return fmt.Errorf("migrate addressing for vlan %d: %w", vlan.VID, err)
		}
		migrated++
	}

	if migrated == 0 {
		return nil
	}

	var leases []models.IPLease
	if err := db.WithContext(ctx).Where("ip_address LIKE ?", legacyPrefix+"%").
		Find(&leases).Error; err != nil {
		return fmt.Errorf("load leases for addressing migration: %w", err)
	}
	for _, lease := range leases {
		if err := db.WithContext(ctx).Model(&models.IPLease{}).
			Where("id = ?", lease.ID).
			Update("ip_address", rescope(lease.IPAddress)).Error; err != nil {
			return fmt.Errorf("migrate lease %d: %w", lease.ID, err)
		}
	}
	var rules []models.FirewallRule
	if err := db.WithContext(ctx).Where("dst_ip LIKE ?", legacyPrefix+"%").
		Find(&rules).Error; err != nil {
		return fmt.Errorf("load firewall rules for addressing migration: %w", err)
	}
	for _, rule := range rules {
		if err := db.WithContext(ctx).Model(&models.FirewallRule{}).
			Where("id = ?", rule.ID).
			Update("dst_ip", rescope(rule.DstIP)).Error; err != nil {
			return fmt.Errorf("migrate firewall rule %d: %w", rule.ID, err)
		}
	}

	slog.WarnContext(ctx, "migrated segment addressing from the superseded 10.0.x scheme; "+
		"a ruleset built from the old values would have matched no real traffic",
		"segments", migrated, "leases", len(leases), "rules", len(rules))
	return nil
}

func rescope(addr string) string {
	if !strings.HasPrefix(addr, legacyPrefix) {
		return addr
	}
	return currentPrefix + strings.TrimPrefix(addr, legacyPrefix)
}

const onboardingSSID = "VantageOS"

var legacySSIDs = []string{"SecurityHub", "VantageOS-Setup"}

func MigrateOnboardingSSID(ctx context.Context, db *gorm.DB) error {
	var settings models.WiFiSettings
	err := db.WithContext(ctx).First(&settings, models.WiFiSettingsID).Error
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound):
		return nil
	case err != nil:
		return fmt.Errorf("load wifi settings for ssid migration: %w", err)
	case !slices.Contains(legacySSIDs, settings.SSID):
		return nil
	}

	from := settings.SSID
	if err := db.WithContext(ctx).Model(&settings).
		Update("SSID", onboardingSSID).Error; err != nil {
		return fmt.Errorf("migrate onboarding ssid: %w", err)
	}
	slog.WarnContext(ctx, "renamed the superseded onboarding SSID to the one the appliance "+
		"broadcasts; enrolment responses were naming a network that does not exist",
		"from", from, "to", onboardingSSID)
	return nil
}
