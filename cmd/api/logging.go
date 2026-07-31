package main

import (
	"log/slog"
	"os"
	"path/filepath"
)

// setupLogger installs the process-wide structured logger. Source locations are trimmed to the
// base filename so log lines stay readable on a console attached to the hub over serial.
//
// Nothing here may ever log a credential: per CLAUDE.md 6.4 and 13.14, passwords, session and
// CSRF tokens, TOTP secrets, recovery codes and PSK values never reach a log sink. Log the
// session ID instead of the session token (CLAUDE.md 10).
func setupLogger(level slog.Level) {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level:     level,
		AddSource: true,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.SourceKey {
				s := a.Value.Any().(*slog.Source)
				s.File = filepath.Base(s.File)
				return slog.Any(a.Key, s)
			}
			return a
		},
	})))
}
