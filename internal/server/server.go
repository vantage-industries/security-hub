// Package server constructs the Echo instance and registers every route.
package server

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/labstack/echo/v4"
	echomw "github.com/labstack/echo/v4/middleware"

	"security-hub/internal/apierr"
	"security-hub/internal/config"
	"security-hub/internal/handlers"
	"security-hub/internal/middleware"
)

// Server owns the HTTP surface.
type Server struct {
	echo *echo.Echo
	cfg  *config.Config
}

// New builds the server, installs the middleware chain and registers the routes.
//
// The chain order below is load-bearing, not stylistic:
//
//		RequestID -> Logger -> Recover -> SecurityHeaders -> CORS -> BodyLimit ->
//		SetupGate -> [per-route] RateLimit -> Authenticated -> NoStore -> CSRF -> RequirePermission
//
//	  - SetupGate precedes everything authentication-related because on a fresh database
//	    /auth/login must answer 503 setup_required, not 401 (CLAUDE.md 13.3).
//	  - CSRF follows Authenticated because the token is bound to the session, which does not exist
//	    until authentication has run (DECISIONS.md A30).
//	  - NoStore follows Authenticated because it only marks authenticated responses.
func New(cfg *config.Config, deps handlers.Deps, mw *middleware.Set, logger *slog.Logger) (*Server, error) {
	e := echo.New()
	e.HideBanner = true
	e.HidePort = true

	validator, err := middleware.NewValidator()
	if err != nil {
		return nil, fmt.Errorf("build validator: %w", err)
	}
	e.Validator = validator

	// Without this, Echo's default handler answers bind failures, 404s and 405s with its own
	// {"message": ...} shape — the paths no handler test covers (DECISIONS.md A41).
	e.HTTPErrorHandler = apierr.HTTPErrorHandler(logger)

	e.Pre(echomw.RemoveTrailingSlash())
	e.Use(
		middleware.RequestID(),
		middleware.Logger(logger),
		echomw.Recover(),
		middleware.SecurityHeaders(),
		middleware.CORS(cfg.CORS),
		echomw.BodyLimit(cfg.Server.BodyLimit),
		mw.SetupGate(),
	)

	registerRoutes(e, deps, mw, cfg)

	return &Server{echo: e, cfg: cfg}, nil
}

// Start begins serving. It blocks until the server stops.
func (s *Server) Start() error {
	address := fmt.Sprintf("%s:%d", s.cfg.Server.Host, s.cfg.Server.Port)
	slog.Info("listening", "address", address, "environment", s.cfg.Environment)
	return s.echo.Start(address)
}

// Shutdown stops the server gracefully.
func (s *Server) Shutdown(ctx context.Context) error {
	return s.echo.Shutdown(ctx)
}

// Echo exposes the router, for tests that drive it with httptest.
func (s *Server) Echo() *echo.Echo { return s.echo }

// Handler returns the server as an http.Handler.
func (s *Server) Handler() http.Handler { return s.echo }
