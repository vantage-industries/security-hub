package runner

import (
	"context"
	"strings"
	"sync"
)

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

func (s *Scripted) Respond(key, stdout string) *Scripted {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.responses[key] = Result{Stdout: stdout}
	return s
}

func (s *Scripted) Fail(key string, err error) *Scripted {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.errs[key] = err
	return s
}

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
