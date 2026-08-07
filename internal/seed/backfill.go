package seed

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"gorm.io/gorm"

	"security-hub/internal/models"
)

// vlanTopology is the appliance's kernel-side view of each segment: which interface carries it
// and whether the IDS inspects it. It is separate from the seed's VLAN rows because these two
// columns arrived after databases already existed in the field, and a seed that only runs on an
// empty database would never reach them.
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

// BackfillVLANTopology fills in InterfaceName for segments that have none.
//
// It runs on every start, not only on an empty database. A VLAN row written before these
// columns existed carries an empty interface name, and the consequences are silent rather than
// loud: the renderer falls back to matching on subnets, which a device can spoof by configuring
// another segment's address, and the IDS queue rules vanish from the ruleset entirely while
// every chain still reads as correct.
//
// Only empty values are written. An operator who has deliberately renamed an interface keeps
// their change — this repairs an absence, it does not enforce a policy.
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
			continue // a segment the appliance does not realise in the kernel, e.g. reserved 99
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

// legacyPrefix is the addressing the seed used before it was aligned with the appliance. A row
// still carrying it was written by that older seed and has never been touched since.
const legacyPrefix = "10.0."

// currentPrefix is what the appliance actually uses. Both schemes put the VID in the third
// octet; only the leading two differ, which is what makes the repair a pure substitution.
const currentPrefix = "192.168."

// MigrateLegacyAddressing rewrites segment addresses that still use the pre-alignment `10.0.x`
// scheme, and the device leases that go with them.
//
// This exists because the failure it prevents is invisible. The renderer builds `@lan_subnets`
// from these rows, and the masquerade and DNS-interception rules match against that set — so a
// ruleset built from stale subnets matches no real traffic at all. Every segment loses its
// internet while the ruleset reads as entirely correct, which is the worst way for a firewall
// to be wrong.
//
// It rewrites **only** values that match the old seed exactly. An operator running a genuinely
// different scheme, or one who has renumbered a segment deliberately, keeps what they chose:
// an exact match with a superseded default is evidence of staleness, anything else is evidence
// of intent.
func MigrateLegacyAddressing(ctx context.Context, db *gorm.DB) error {
	var vlans []models.VLAN
	if err := db.WithContext(ctx).Find(&vlans).Error; err != nil {
		return fmt.Errorf("load vlans for addressing migration: %w", err)
	}

	var migrated int
	for _, vlan := range vlans {
		expected := fmt.Sprintf("%s%d.0/24", legacyPrefix, vlan.VID)
		if vlan.SubnetCIDR != expected {
			continue // renumbered, already migrated, or never on the old scheme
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

	// Leases carry the addresses those subnets handed out. Leaving them behind would point
	// device-scoped rules — a timed internet window among them — at addresses in a segment that
	// no longer exists.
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

	// Firewall rules pin the address they were written for, so the same substitution applies.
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

// rescope swaps the leading two octets, leaving the rest — including the VID in the third
// octet — untouched.
func rescope(addr string) string {
	if !strings.HasPrefix(addr, legacyPrefix) {
		return addr
	}
	return currentPrefix + strings.TrimPrefix(addr, legacyPrefix)
}
