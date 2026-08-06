//go:build linux

package linux

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"gorm.io/gorm"

	"security-hub/internal/database"
	"security-hub/internal/models"
	"security-hub/internal/system"
)

// DHCP is the real system.DHCPManager for reads. Only ActiveLeases is real here (Step 4);
// SetReservation and RemoveReservation still delegate to the embedded fallback until Step 7
// lands the dhcp-hostsfile writer plus SIGHUP.
type DHCP struct {
	system.DHCPManager // fallback for the reservation writes

	db        *gorm.DB
	leasePath string
}

// NewDHCP builds a DHCP reading leasePath (dnsmasq's lease file, per system.paths in config)
// and resolving VLANs against db.
//
// db is only the fallback: the query in ActiveLeases resolves its handle through
// database.FromContext, so a read performed inside a caller's transaction joins it. With
// SetMaxOpenConns(1) a read blocks on the single connection just as readily as a write, and
// deadlocking against the caller's own transaction is not a theoretical concern.
func NewDHCP(fallback system.DHCPManager, db *gorm.DB, leasePath string) *DHCP {
	return &DHCP{DHCPManager: fallback, db: db, leasePath: leasePath}
}

var _ system.DHCPManager = (*DHCP)(nil)

// ActiveLeases parses the dnsmasq lease file and stamps each lease with the VLAN whose
// deployed subnet contains its address. This is the DHCP server's own view of the network,
// which callers reconcile against the database — never the other way around.
func (d *DHCP) ActiveLeases(ctx context.Context) ([]system.Lease, error) {
	raw, err := os.ReadFile(d.leasePath)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		// dnsmasq creates the file when it hands out its first lease; an appliance that has
		// not written one yet has an empty table, not a broken one.
		return []system.Lease{}, nil
	case err != nil:
		return nil, fmt.Errorf("read dnsmasq leases %s: %w", d.leasePath, err)
	}

	leases := ParseDnsmasqLeases(string(raw), time.Now().UTC())

	var vlans []models.VLAN
	if err := database.FromContext(ctx, d.db).WithContext(ctx).
		Where("is_deployed = ?", true).
		Find(&vlans).Error; err != nil {
		return nil, fmt.Errorf("load deployed vlans: %w", err)
	}

	return ResolveLeaseVLANs(leases, vlans), nil
}
