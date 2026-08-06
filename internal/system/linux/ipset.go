//go:build linux

package linux

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"security-hub/internal/system"
	"security-hub/internal/system/runner"
)

const ipsetPath = "/usr/sbin/ipset"

// Ipset is the real system.IpsetManager for the Step 4 read path. It embeds the fallback so
// GrantInternetWindow and RevokeInternetWindow keep their mock behaviour until Step 6 lands
// the writers; only ActiveWindows reaches the kernel.
type Ipset struct {
	system.IpsetManager // fallback for the write methods until Step 6
	run                 runner.Runner
}

func NewIpset(fallback system.IpsetManager, run runner.Runner) *Ipset {
	return &Ipset{IpsetManager: fallback, run: run}
}

var _ system.IpsetManager = (*Ipset)(nil)

// ActiveWindows dumps the internet-window set and reports every live member. `save` output is
// parsed rather than `list` — it is the machine-readable format, one member per line, stable
// across ipset versions.
//
// A "does not exist" failure is an empty result, not an error: the set is only created by
// Step 6's first grant, so on a hub that has never granted a window its absence is the truth,
// not a fault worth alarming the status page over.
func (i *Ipset) ActiveWindows(ctx context.Context) ([]system.Window, error) {
	res, err := i.run.Run(ctx, runner.Command{Path: ipsetPath, Args: []string{"save", InternetWindowSet}})
	if err != nil {
		var exitErr *runner.ExitError
		if errors.As(err, &exitErr) && strings.Contains(exitErr.Stderr, "does not exist") {
			return []system.Window{}, nil
		}
		return nil, fmt.Errorf("ipset save %s: %w", InternetWindowSet, err)
	}
	return ParseIpsetSave(res.Stdout, time.Now().UTC()), nil
}
