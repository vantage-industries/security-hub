package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	DefaultTimeout = 10 * time.Second
	MaxOutputBytes = 1 << 20
	waitDelay      = 2 * time.Second
)

var ErrNotAllowed = errors.New("binary not in the allow-list")

type Command struct {
	Path      string
	Args      []string
	Stdin     []byte
	Timeout   time.Duration
	Sensitive bool
	// Quiet marks a command whose non-zero exit is an expected answer rather than a fault —
	// probing for an nft set that does not exist yet, for instance. Without it the reconciler
	// would log a warning for each such probe on every pass, and real failures would be lost in
	// the noise.
	Quiet bool
}

type Result struct {
	Stdout   string
	Stderr   string
	ExitCode int
	Duration time.Duration
}

type ExitError struct {
	Path     string
	ExitCode int
	Stderr   string
}

func (e *ExitError) Error() string {
	msg := strings.TrimSpace(e.Stderr)
	if msg == "" {
		msg = "no stderr output"
	}
	return fmt.Sprintf("%s exited %d: %s", e.Path, e.ExitCode, msg)
}

type Runner interface {
	Run(ctx context.Context, cmd Command) (Result, error)
}

type Exec struct {
	allowed map[string]struct{}
	timeout time.Duration
}

var _ Runner = (*Exec)(nil)

func New(allowed []string) (*Exec, error) {
	if len(allowed) == 0 {
		return nil, errors.New("runner: allow-list must not be empty")
	}
	set := make(map[string]struct{}, len(allowed))
	for _, p := range allowed {
		if !filepath.IsAbs(p) {
			return nil, fmt.Errorf("runner: allow-list entry %q is not an absolute path", p)
		}
		set[filepath.Clean(p)] = struct{}{}
	}
	return &Exec{allowed: set, timeout: DefaultTimeout}, nil
}

func (e *Exec) Allowed() []string {
	out := make([]string, 0, len(e.allowed))
	for p := range e.allowed {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// Missing reports allow-listed paths this host cannot actually run.
//
// Existence is not enough: a file that is present but not executable, or a directory sitting
// where a binary should be, passes a bare os.Stat and then fails at exec time — which reports
// the capability as available right up until the moment it is used. Stat follows symlinks, so a
// binary reached through one is judged by its target.
func (e *Exec) Missing() []string {
	var missing []string
	for p := range e.allowed {
		info, err := os.Stat(p)
		switch {
		case err != nil:
			missing = append(missing, p)
		case info.IsDir(), info.Mode().Perm()&0o111 == 0:
			missing = append(missing, p)
		}
	}
	sort.Strings(missing)
	return missing
}

func (e *Exec) Run(ctx context.Context, cmd Command) (Result, error) {
	path := filepath.Clean(cmd.Path)
	if _, ok := e.allowed[path]; !ok {
		return Result{}, fmt.Errorf("runner: %s: %w", cmd.Path, ErrNotAllowed)
	}

	timeout := cmd.Timeout
	if timeout <= 0 {
		timeout = e.timeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	c := exec.CommandContext(ctx, path, cmd.Args...)
	if len(cmd.Stdin) > 0 {
		c.Stdin = bytes.NewReader(cmd.Stdin)
	}
	var stdout, stderr boundedBuffer
	c.Stdout, c.Stderr = &stdout, &stderr
	configure(c)

	started := time.Now()
	runErr := c.Run()
	elapsed := time.Since(started)

	res := Result{Stdout: stdout.String(), Stderr: stderr.String(), Duration: elapsed}

	attrs := []any{"path", path, "duration_ms", elapsed.Milliseconds()}
	if cmd.Sensitive {
		attrs = append(attrs, "args", "[redacted]")
	} else {
		attrs = append(attrs, "args", cmd.Args)
	}

	var exitErr *exec.ExitError
	switch {
	case runErr == nil:
		slog.DebugContext(ctx, "system command completed", attrs...)
		return res, nil

	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		res.ExitCode = -1
		slog.ErrorContext(ctx, "system command timed out", attrs...)
		return res, fmt.Errorf("runner: %s timed out after %s: %w", path, timeout, context.DeadlineExceeded)

	case errors.As(runErr, &exitErr):
		res.ExitCode = exitErr.ExitCode()
		attrs = append(attrs, "exit_code", res.ExitCode, "stderr", strings.TrimSpace(res.Stderr))
		if cmd.Quiet {
			slog.DebugContext(ctx, "system command exited non-zero (expected)", attrs...)
		} else {
			slog.WarnContext(ctx, "system command exited non-zero", attrs...)
		}
		return res, &ExitError{Path: path, ExitCode: res.ExitCode, Stderr: res.Stderr}

	default:
		res.ExitCode = -1
		slog.ErrorContext(ctx, "system command failed to start", append(attrs, "error", runErr)...)
		return res, fmt.Errorf("runner: %s: %w", path, runErr)
	}
}

type boundedBuffer struct {
	buf       bytes.Buffer
	truncated bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	switch remaining := MaxOutputBytes - b.buf.Len(); {
	case remaining <= 0:
		b.truncated = len(p) > 0
	case len(p) > remaining:
		b.buf.Write(p[:remaining])
		b.truncated = true
	default:
		b.buf.Write(p)
	}
	return len(p), nil
}

func (b *boundedBuffer) String() string {
	if b.truncated {
		return b.buf.String() + "\n[output truncated]"
	}
	return b.buf.String()
}
