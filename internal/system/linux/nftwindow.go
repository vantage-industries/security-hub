//go:build linux

package linux

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"gorm.io/gorm"

	"security-hub/internal/database"
	"security-hub/internal/models"
	"security-hub/internal/system"
	"security-hub/internal/system/runner"
)

var ErrNoWindowSet = errors.New("segment has no internet-window set in the ruleset")

type NftWindows struct {
	run    runner.Runner
	db     *gorm.DB
	table  string
	family string
}

func NewNftWindows(run runner.Runner, db *gorm.DB, family, table string) *NftWindows {
	return &NftWindows{run: run, db: db, table: table, family: family}
}

var _ system.InternetWindowManager = (*NftWindows)(nil)

func (n *NftWindows) setFor(ctx context.Context, vid uint) (string, error) {
	var vlan models.VLAN
	err := database.FromContext(ctx, n.db).WithContext(ctx).
		Where("vid = ?", vid).First(&vlan).Error
	if err != nil {
		return "", fmt.Errorf("resolve vlan %d for its window set: %w", vid, err)
	}
	return WindowSetName(vlan.Name), nil
}

func (n *NftWindows) GrantInternetWindow(ctx context.Context, vid uint, ip string, ttl time.Duration) error {
	if ttl <= 0 {
		return fmt.Errorf("internet window ttl must be positive, got %s", ttl)
	}
	set, err := n.setFor(ctx, vid)
	if err != nil {
		return err
	}

	seconds := int64(ttl.Seconds())
	if seconds < 1 {
		seconds = 1
	}
	element := fmt.Sprintf("{ %s timeout %ds }", ip, seconds)

	_, err = n.run.Run(ctx, runner.Command{
		Path: nftPath,
		Args: []string{"add", "element", n.family, n.table, set, element},
	})
	if err != nil {
		return n.translate(err, set, "grant")
	}
	return nil
}

func (n *NftWindows) RevokeInternetWindow(ctx context.Context, vid uint, ip string) error {
	set, err := n.setFor(ctx, vid)
	if err != nil {
		return err
	}

	_, err = n.run.Run(ctx, runner.Command{
		Path: nftPath,
		Args: []string{"delete", "element", n.family, n.table, set, fmt.Sprintf("{ %s }", ip)},
	})
	if err != nil {
		var exitErr *runner.ExitError
		if errors.As(err, &exitErr) && strings.Contains(exitErr.Stderr, "No such file or directory") {
			return nil
		}
		return n.translate(err, set, "revoke")
	}
	return nil
}

func (n *NftWindows) ActiveWindows(ctx context.Context) ([]system.Window, error) {
	var vlans []models.VLAN
	if err := database.FromContext(ctx, n.db).WithContext(ctx).
		Where("is_deployed = ?", true).Order("vid asc").Find(&vlans).Error; err != nil {
		return nil, fmt.Errorf("load deployed vlans: %w", err)
	}

	now := time.Now().UTC()
	var all []system.Window
	for _, vlan := range vlans {
		set := WindowSetName(vlan.Name)
		res, err := n.run.Run(ctx, runner.Command{
			Path:  nftPath,
			Args:  []string{"-j", "list", "set", n.family, n.table, set},
			Quiet: true,
		})
		if err != nil {
			var exitErr *runner.ExitError
			if errors.As(err, &exitErr) {
				continue
			}
			return nil, fmt.Errorf("nft list set %s: %w", set, err)
		}

		windows, err := ParseNftSetElements([]byte(res.Stdout), vlan.VID, now)
		if err != nil {
			return nil, err
		}
		all = append(all, windows...)
	}
	return all, nil
}

func (n *NftWindows) translate(err error, set, op string) error {
	var exitErr *runner.ExitError
	if errors.As(err, &exitErr) && strings.Contains(exitErr.Stderr, "No such file or directory") {
		return fmt.Errorf("%w: %s", ErrNoWindowSet, set)
	}
	return fmt.Errorf("nft %s element in %s: %w", op, set, err)
}
