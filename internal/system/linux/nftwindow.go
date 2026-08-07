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

// ErrNoWindowSet is returned when a segment has no window set in the deployed ruleset. Only
// segments whose policy denies internet by default declare one — quarantine, cam and iot. A
// grant against trusted or guest is a caller error, not something to invent a set for: adding
// one here would create a kernel object no rule matches on, and the window would appear to
// work while changing nothing.
var ErrNoWindowSet = errors.New("segment has no internet-window set in the ruleset")

// NftWindows is the real system.InternetWindowManager. It adds and removes elements in the
// per-segment timeout sets the deployed `table ip vantageos` already declares; it never
// rewrites the ruleset, so a grant cannot disturb the firewall and the kernel owns every
// countdown.
type NftWindows struct {
	run    runner.Runner
	db     *gorm.DB
	table  string // nft table holding the window sets, system.nft_table
	family string
}

// NewNftWindows builds the manager. db resolves a VLAN's machine name, which is what the set is
// named after; it goes through database.FromContext so a lookup inside a caller's transaction
// joins it rather than blocking on the single connection.
func NewNftWindows(run runner.Runner, db *gorm.DB, family, table string) *NftWindows {
	return &NftWindows{run: run, db: db, table: table, family: family}
}

var _ system.InternetWindowManager = (*NftWindows)(nil)

// setFor resolves the set name for a segment. The lookup is by VLAN rather than by a hardcoded
// map so a renamed or added segment needs no code change.
func (n *NftWindows) setFor(ctx context.Context, vid uint) (string, error) {
	var vlan models.VLAN
	err := database.FromContext(ctx, n.db).WithContext(ctx).
		Where("vid = ?", vid).First(&vlan).Error
	if err != nil {
		return "", fmt.Errorf("resolve vlan %d for its window set: %w", vid, err)
	}
	return WindowSetName(vlan.Name), nil
}

// GrantInternetWindow adds ip to the segment's set with a native timeout. `add element` replaces
// an existing member, so re-granting extends the window rather than stacking two entries.
func (n *NftWindows) GrantInternetWindow(ctx context.Context, vid uint, ip string, ttl time.Duration) error {
	if ttl <= 0 {
		return fmt.Errorf("internet window ttl must be positive, got %s", ttl)
	}
	set, err := n.setFor(ctx, vid)
	if err != nil {
		return err
	}

	// Seconds, floored to at least one: nft rejects a zero timeout, and a sub-second window is
	// not a thing an operator can have meant.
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

// RevokeInternetWindow deletes ip ahead of its natural expiry. A member that is already gone —
// expired between the decision and the call — is not an error: the intent is "this address must
// not have a window", and it does not.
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
			return nil // the element (or the set) is already gone
		}
		return n.translate(err, set, "revoke")
	}
	return nil
}

// ActiveWindows reads every segment's set and reports the union. A segment without a set
// contributes nothing rather than failing the call: most segments legitimately have none, and
// the dashboard asking "what is granted right now" should not go blank because of it.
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
			Path: nftPath,
			Args: []string{"-j", "list", "set", n.family, n.table, set},
			// Absent until the table is applied, and absent for every segment that has no
			// window feature. Both are answers, not faults.
			Quiet: true,
		})
		if err != nil {
			var exitErr *runner.ExitError
			if errors.As(err, &exitErr) {
				continue // no such set for this segment; it simply has no window feature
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

// translate turns a missing set into ErrNoWindowSet so the service layer can say which segment
// has no window feature, rather than surfacing nft's stderr to an operator.
func (n *NftWindows) translate(err error, set, op string) error {
	var exitErr *runner.ExitError
	if errors.As(err, &exitErr) && strings.Contains(exitErr.Stderr, "No such file or directory") {
		return fmt.Errorf("%w: %s", ErrNoWindowSet, set)
	}
	return fmt.Errorf("nft %s element in %s: %w", op, set, err)
}
