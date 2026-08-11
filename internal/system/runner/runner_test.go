package runner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

// These tests exercise the runner against coreutils binaries present on both macOS (development)
// and the Pi (target). Nothing here touches a product daemon.
const (
	binEcho  = "/bin/echo"
	binCat   = "/bin/cat"
	binSleep = "/bin/sleep"
)

func newTestExec(t *testing.T) *Exec {
	t.Helper()
	e, err := New([]string{binEcho, binCat, binSleep})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return e
}

func TestNewRejectsRelativePaths(t *testing.T) {
	if _, err := New([]string{"echo"}); err == nil {
		t.Fatal("expected a relative allow-list entry to be rejected")
	}
	if _, err := New(nil); err == nil {
		t.Fatal("expected an empty allow-list to be rejected")
	}
}

func TestRunRejectsBinaryOutsideAllowList(t *testing.T) {
	e := newTestExec(t)
	_, err := e.Run(context.Background(), Command{Path: "/bin/ls"})
	if !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("want ErrNotAllowed, got %v", err)
	}
}

// A path that escapes the allow-list by traversal must be rejected too: the allow-list is a
// security control, and one that only compares raw strings would be trivially bypassed.
func TestRunRejectsTraversalOntoAllowedName(t *testing.T) {
	e := newTestExec(t)
	_, err := e.Run(context.Background(), Command{Path: "/bin/../usr/bin/../bin/ls"})
	if !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("want ErrNotAllowed, got %v", err)
	}
}

func TestRunCapturesStdout(t *testing.T) {
	e := newTestExec(t)
	res, err := e.Run(context.Background(), Command{Path: binEcho, Args: []string{"hello"}})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if strings.TrimSpace(res.Stdout) != "hello" {
		t.Fatalf("stdout = %q, want %q", res.Stdout, "hello")
	}
	if res.ExitCode != 0 {
		t.Fatalf("exit code = %d, want 0", res.ExitCode)
	}
}

func TestRunPassesStdin(t *testing.T) {
	e := newTestExec(t)
	res, err := e.Run(context.Background(), Command{
		Path:      binCat,
		Stdin:     []byte("secret-material"),
		Sensitive: true,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Stdout != "secret-material" {
		t.Fatalf("stdout = %q", res.Stdout)
	}
}

func TestRunReportsExitError(t *testing.T) {
	e := newTestExec(t)
	res, err := e.Run(context.Background(),
		Command{Path: binCat, Args: []string{"/nonexistent-securityhub-test"}})

	var exitErr *ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("want *ExitError, got %v", err)
	}
	if exitErr.ExitCode == 0 {
		t.Fatal("ExitError carries exit code 0")
	}
	// stderr must survive alongside the error — it is the only diagnostic a caller gets.
	if strings.TrimSpace(res.Stderr) == "" {
		t.Fatal("stderr was discarded on failure")
	}
}

func TestRunTimesOut(t *testing.T) {
	e := newTestExec(t)
	started := time.Now()
	_, err := e.Run(context.Background(),
		Command{Path: binSleep, Args: []string{"30"}, Timeout: 200 * time.Millisecond})

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want context.DeadlineExceeded, got %v", err)
	}
	// A timeout that is reported but not enforced would be worse than none, so assert the call
	// actually returned promptly rather than after the full sleep.
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Fatalf("timeout not enforced: Run took %s", elapsed)
	}
	// Specifically not an ExitError: a killed process must not look like a command that answered.
	var exitErr *ExitError
	if errors.As(err, &exitErr) {
		t.Fatal("timeout was misreported as a non-zero exit")
	}
}

func TestRunHonoursCallerCancellation(t *testing.T) {
	e := newTestExec(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := e.Run(ctx, Command{Path: binSleep, Args: []string{"30"}}); err == nil {
		t.Fatal("expected an error from an already-cancelled context")
	}
}

func TestMissingReportsAbsentBinaries(t *testing.T) {
	e, err := New([]string{binEcho, "/usr/sbin/definitely-not-installed"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	missing := e.Missing()
	if len(missing) != 1 || missing[0] != "/usr/sbin/definitely-not-installed" {
		t.Fatalf("Missing() = %v", missing)
	}
	if len(e.Allowed()) != 2 {
		t.Fatalf("Allowed() = %v", e.Allowed())
	}
}

// A present-but-unrunnable path is the failure mode that reads as success: the probed appliance
// carried a /usr/sbin/ipset that existed and could not be executed, and a bare existence check
// reported the capability as available right up until something tried to use it.
func TestMissingReportsPresentButUnrunnablePaths(t *testing.T) {
	dir := t.TempDir()

	notExecutable := filepath.Join(dir, "not-executable")
	if err := os.WriteFile(notExecutable, []byte("#!/bin/sh\n"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	directory := filepath.Join(dir, "a-directory")
	if err := os.Mkdir(directory, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	executable := filepath.Join(dir, "executable")
	if err := os.WriteFile(executable, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatalf("write: %v", err)
	}

	e, err := New([]string{notExecutable, directory, executable})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	missing := e.Missing()
	want := []string{directory, executable, notExecutable}
	sort.Strings(want)
	want = slices.DeleteFunc(want, func(p string) bool { return p == executable })

	if !slices.Equal(missing, want) {
		t.Fatalf("Missing() = %v, want %v", missing, want)
	}
}

func TestBoundedBufferTruncates(t *testing.T) {
	var b boundedBuffer
	chunk := make([]byte, MaxOutputBytes/2)

	for range 4 {
		// Write must always report the full length, or the child would see a short write and fail.
		if n, err := b.Write(chunk); n != len(chunk) || err != nil {
			t.Fatalf("Write = (%d, %v)", n, err)
		}
	}
	out := b.String()
	if !strings.HasSuffix(out, "[output truncated]") {
		t.Fatal("truncation was not reported")
	}
	if len(out) > MaxOutputBytes+64 {
		t.Fatalf("buffer grew past the cap: %d bytes", len(out))
	}
}

func TestScriptedMatchesFullCommandThenPath(t *testing.T) {
	s := NewScripted().
		Respond("/usr/sbin/nft list set inet securityhub win5", "specific").
		Respond("/usr/sbin/nft", "fallback")

	ctx := context.Background()
	res, _ := s.Run(ctx, Command{Path: "/usr/sbin/nft", Args: []string{"list", "set", "inet", "securityhub", "win5"}})
	if res.Stdout != "specific" {
		t.Fatalf("full-key lookup failed: %q", res.Stdout)
	}
	res, _ = s.Run(ctx, Command{Path: "/usr/sbin/nft", Args: []string{"version"}})
	if res.Stdout != "fallback" {
		t.Fatalf("path fallback failed: %q", res.Stdout)
	}
	if got := len(s.Calls()); got != 2 {
		t.Fatalf("Calls() recorded %d invocations, want 2", got)
	}
}

func TestScriptedReturnsRegisteredError(t *testing.T) {
	sentinel := errors.New("boom")
	s := NewScripted().Fail("/usr/sbin/nft", sentinel)
	if _, err := s.Run(context.Background(), Command{Path: "/usr/sbin/nft"}); !errors.Is(err, sentinel) {
		t.Fatalf("want sentinel, got %v", err)
	}
}
