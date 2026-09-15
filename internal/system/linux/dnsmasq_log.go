//go:build linux

package linux

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"time"

	"security-hub/internal/system"
)

const resolverTailBytes = 512 << 10

// ResolverLog reads dnsmasq's log file. It needs `log-queries`, `log-dhcp` and a `log-facility`
// pointing at a file the API can read; without them the file is absent or empty and every pass
// records nothing, which is why the preflight names the path explicitly.
type ResolverLog struct {
	path string
}

func NewResolverLog(path string) *ResolverLog {
	return &ResolverLog{path: path}
}

var _ system.ResolverLogReader = (*ResolverLog)(nil)

// Observations returns the queries and DHCP fingerprints logged at or after since.
//
// A missing log is an empty result, not an error: dnsmasq may simply not be logging yet, and
// failing the whole observation pass over it would cost the station and lease reads too.
func (r *ResolverLog) Observations(ctx context.Context, since time.Time, limit int) (system.ResolverObservations, error) {
	if r.path == "" {
		return system.ResolverObservations{}, nil
	}

	f, err := os.Open(r.path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return system.ResolverObservations{}, nil
		}
		return system.ResolverObservations{}, fmt.Errorf("open resolver log %s: %w", r.path, err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return system.ResolverObservations{}, fmt.Errorf("stat resolver log %s: %w", r.path, err)
	}

	var offset int64
	if info.Size() > resolverTailBytes {
		offset = info.Size() - resolverTailBytes
	}
	raw := make([]byte, info.Size()-offset)
	if _, err := f.ReadAt(raw, offset); err != nil && !errors.Is(err, io.EOF) {
		return system.ResolverObservations{}, fmt.Errorf("read resolver log %s: %w", r.path, err)
	}

	return FilterResolverObservations(ParseResolverLog(raw, time.Now().UTC()), since, limit), nil
}
