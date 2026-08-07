package seed

import (
	"context"
	"fmt"
	"log/slog"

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
