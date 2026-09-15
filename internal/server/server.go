package server

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/labstack/echo/v4"
	echomw "github.com/labstack/echo/v4/middleware"

	// The generated OpenAPI document registers itself with the swag runtime from this package's
	// init, which is what echo-swagger serves. It is a blank import because nothing references it
	// by name — and it does not exist until `make docs` has run at least once.
	_ "security-hub/docs"

	"security-hub/internal/apierr"
	"security-hub/internal/config"
	"security-hub/internal/handlers"
	"security-hub/internal/middleware"
)

type Server struct {
	echo *echo.Echo
	cfg  *config.Config
}

func New(cfg *config.Config, deps handlers.Deps, mw *middleware.Set, logger *slog.Logger) (*Server, error) {
	e := echo.New()
	e.HideBanner = true
	e.HidePort = true
	e.IPExtractor = echo.ExtractIPFromXFFHeader(
		echo.TrustLoopback(true),
		echo.TrustLinkLocal(false),
		echo.TrustPrivateNet(false),
	)

	validator, err := middleware.NewValidator()
	if err != nil {
		return nil, fmt.Errorf("build validator: %w", err)
	}
	e.Validator = validator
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
func (s *Server) Start() error {
	address := fmt.Sprintf("%s:%d", s.cfg.Server.Host, s.cfg.Server.Port)
	slog.Info("listening", "address", address, "environment", s.cfg.Environment)
	return s.echo.Start(address)
}

func (s *Server) Shutdown(ctx context.Context) error {
	return s.echo.Shutdown(ctx)
}

func (s *Server) Echo() *echo.Echo { return s.echo }

func (s *Server) Handler() http.Handler { return s.echo }
