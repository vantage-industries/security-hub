package server

import (
	"net/http"

	"github.com/labstack/echo/v4"
)

func RegisterRoutes(echoInstance *echo.Echo, server *Server) {
	api := echoInstance.Group("/api")

	// Config
	api.GET("/get-config", server.HandleGetConfig)
	api.GET("/get-preset", server.HandleGetPreset)
}

func (s *Server) HelloWorldHandler(c echo.Context) error {
	resp := map[string]string{
		"message": "Hello World",
	}

	return c.JSON(http.StatusOK, resp)
}

func (s *Server) healthHandler(c echo.Context) error {
	return c.JSON(http.StatusOK, s.db.Health())
}
