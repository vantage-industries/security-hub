package server

import (
	"fmt"
	"log/slog"
	"net/http"

	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
)

type Server struct {
	Echo *echo.Echo
}

func NewServer() (*Server, error) {
	echoInstance := echo.New()
	echoInstance.HideBanner = true

	echoInstance.Use(middleware.RequestLogger())
	echoInstance.Use(middleware.Recover())
	echoInstance.Use(middleware.CORSWithConfig(middleware.CORSConfig{
		AllowOrigins: []string{"*"},
		AllowMethods: []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodOptions},
	}))

	server := &Server{
		Echo: echoInstance,
	}

	RegisterRoutes(echoInstance, server)

	return server, nil
}

func (server *Server) Start() error {
	address := fmt.Sprintf("%s:%d", "0.0.0.0", 5000)
	slog.Info("Starting server", "address", address)
	return server.Echo.Start(address)
}
