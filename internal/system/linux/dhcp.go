//go:build linux

package linux

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"strings"
	"time"

	"gorm.io/gorm"

	"security-hub/internal/database"
	"security-hub/internal/models"
	"security-hub/internal/system"
	"security-hub/internal/system/runner"
)

type DHCP struct {
	db              *gorm.DB
	run             runner.Runner
	leasePath       string
	reservationPath string
	blocklistPath   string
	pidPath         string
}

func NewDHCP(db *gorm.DB, run runner.Runner, leasePath, reservationPath, blocklistPath, pidPath string) *DHCP {
	return &DHCP{
		db:              db,
		run:             run,
		leasePath:       leasePath,
		reservationPath: reservationPath,
		blocklistPath:   blocklistPath,
		pidPath:         pidPath,
	}
}

var _ system.DHCPManager = (*DHCP)(nil)

func (d *DHCP) ActiveLeases(ctx context.Context) ([]system.Lease, error) {
	raw, err := os.ReadFile(d.leasePath)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return []system.Lease{}, nil
	case err != nil:
		return nil, fmt.Errorf("read dnsmasq leases %s: %w", d.leasePath, err)
	}

	var writtenAt time.Time
	if info, statErr := os.Stat(d.leasePath); statErr == nil {
		writtenAt = info.ModTime().UTC()
	}

	leases := ParseDnsmasqLeases(string(raw), time.Now().UTC(), writtenAt)
	if len(leases) == 0 && len(strings.TrimSpace(string(raw))) > 0 {
		slog.WarnContext(ctx, "dhcp: lease file holds entries but none parsed as live; "+
			"every device will keep the address its classification allocated",
			"path", d.leasePath, "bytes", len(raw))
	}

	var vlans []models.VLAN
	if err := database.FromContext(ctx, d.db).WithContext(ctx).
		Where("is_deployed = ?", true).
		Find(&vlans).Error; err != nil {
		return nil, fmt.Errorf("load deployed vlans: %w", err)
	}

	return ResolveLeaseVLANs(leases, vlans), nil
}
