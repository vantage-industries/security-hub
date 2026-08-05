package runner

import (
	"context"
	"strings"
	"sync"
)

// Scripted is a [Runner] that returns canned output instead of starting a process.
//
// It lives in the production package rather than a _test.go file on purpose: the real
// implementations in internal/system are a different package, and their tests need to drive this
// without either duplicating it or exporting a test-only build tag. Nothing in the shipped binary
// constructs one.
//
// Lookup tries the full "path arg1 arg2" key first, then the bare path, so a test can pin one
// specific invocation while letting every other call on the same binary fall through to a default.
// An unmatched command yields a zero Result and no error, which keeps a test focused on the one
// call it cares about.
type Scripted struct {
	mu        sync.Mutex
	responses map[string]Result
	errs      map[string]error
	calls     []Command
}

var _ Runner = (*Scripted)(nil)

func NewScripted() *Scripted {
	return &Scripted{responses: map[string]Result{}, errs: map[string]error{}}
}

// Respond registers stdout for a key: either "path" or "path arg1 arg2".
func (s *Scripted) Respond(key, stdout string) *Scripted {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.responses[key] = Result{Stdout: stdout}
	return s
}

// Fail registers an error for a key.
func (s *Scripted) Fail(key string, err error) *Scripted {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.errs[key] = err
	return s
}

// Calls reports every command received, in order.
func (s *Scripted) Calls() []Command {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Command(nil), s.calls...)
}

func (s *Scripted) Run(_ context.Context, cmd Command) (Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, cmd)

	full := strings.TrimSpace(cmd.Path + " " + strings.Join(cmd.Args, " "))
	for _, key := range []string{full, cmd.Path} {
		if err, ok := s.errs[key]; ok {
			return Result{}, err
		}
		if res, ok := s.responses[key]; ok {
			return res, nil
		}
	}
	return Result{}, nil
}
