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
	"security-hub/internal/system/runner"
)

// DHCP is the real system.DHCPManager: ActiveLeases reads dnsmasq's lease file (Step 4) and
// SyncReservations renders its dhcp-hostsfile and signals it (Step 7).
//
// One operator step stands behind the writer: dnsmasq re-reads a hostsfile on SIGHUP but only
// re-reads its *config* on restart, so the `dhcp-hostsfile=` directive naming reservationPath
// has to exist in the config before any of this takes effect. That directive is added once, by
// hand, with one restart; from then on every reservation is a file write and a signal, with no
// daemon restart and no lease dropped.
type DHCP struct {
	db              *gorm.DB
	run             runner.Runner
	leasePath       string
	reservationPath string
}

// NewDHCP builds a DHCP reading leasePath (dnsmasq's lease file, per system.paths in config),
// writing reservationPath, and resolving VLANs against db.
//
// db is only the fallback: the query in ActiveLeases resolves its handle through
// database.FromContext, so a read performed inside a caller's transaction joins it. With
// SetMaxOpenConns(1) a read blocks on the single connection just as readily as a write, and
// deadlocking against the caller's own transaction is not a theoretical concern.
func NewDHCP(db *gorm.DB, run runner.Runner, leasePath, reservationPath string) *DHCP {
	return &DHCP{db: db, run: run, leasePath: leasePath, reservationPath: reservationPath}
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
