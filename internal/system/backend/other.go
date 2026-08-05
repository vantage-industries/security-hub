//go:build !linux

package backend

import (
	"log/slog"

	"security-hub/internal/system"
)

func newLinux(opts Options) (system.Set, error) {
	slog.Warn("system.backend=linux was requested on a non-Linux host; " +
		"falling back to the mock backend — no OS integration is active")
	return MockSet(opts), nil
}
