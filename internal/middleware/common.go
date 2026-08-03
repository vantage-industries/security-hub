package middleware

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	echomw "github.com/labstack/echo/v4/middleware"
	"golang.org/x/time/rate"

	"security-hub/internal/apierr"
	"security-hub/internal/auth"
	"security-hub/internal/config"
)

func RequestID() echo.MiddlewareFunc {
	const maxLen = 64

	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			id := c.Request().Header.Get(echo.HeaderXRequestID)
			if id == "" || len(id) > maxLen {
				id = uuid.NewString()
			}
			SetRequestID(c, id)
			c.Response().Header().Set(echo.HeaderXRequestID, id)
			return next(c)
		}
	}
}

func Logger(logger *slog.Logger) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			start := time.Now()
			err := next(c)

			attrs := []any{
				"method", c.Request().Method,
				"path", c.Request().URL.Path,
				"status", c.Response().Status,
				"duration_ms", time.Since(start).Milliseconds(),
				"request_id", RequestIDFrom(c),
				"ip", c.RealIP(),
			}
			if session, ok := SessionFrom(c); ok && session != nil {
				attrs = append(attrs, "session_id", session.ID)
			}
			if principal, ok := PrincipalFrom(c); ok {
				attrs = append(attrs, "user_id", principal.UserID)
			}

			switch {
			case err != nil:
				// The error text is logged here and nowhere else; the client gets the envelope.
				logger.Error("request failed", append(attrs, "error", err.Error())...)
			case c.Response().Status >= 500:
				logger.Error("request", attrs...)
			default:
				logger.Info("request", attrs...)
			}
			return err
		}
	}
}

func SecurityHeaders() echo.MiddlewareFunc {
	return echomw.SecureWithConfig(echomw.SecureConfig{
		XSSProtection:      "0", // the header is obsolete and its legacy filter is itself a risk
		ContentTypeNosniff: "nosniff",
		XFrameOptions:      "DENY",
		ReferrerPolicy:     "no-referrer",
	})
}

func NoStore() echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			if _, authenticated := PrincipalFrom(c); authenticated {
				c.Response().Header().Set("Cache-Control", "no-store")
				c.Response().Header().Set("Pragma", "no-cache")
			}
			return next(c)
		}
	}
}

func CORS(cfg config.CORSConfig) echo.MiddlewareFunc {
	return echomw.CORSWithConfig(echomw.CORSConfig{
		AllowOrigins:     cfg.AllowedOrigins,
		AllowCredentials: true,
		AllowMethods: []string{
			http.MethodGet, http.MethodPost, http.MethodPatch,
			http.MethodPut, http.MethodDelete, http.MethodOptions,
		},
		AllowHeaders: []string{
			echo.HeaderContentType, echo.HeaderAccept,
			echo.HeaderXRequestID, auth.CSRFHeaderName,
		},
		ExposeHeaders: []string{echo.HeaderXRequestID},
		MaxAge:        600,
	})
}

// TODO(hardening): persist the counters so a restart cannot be used to clear them.
func LoginRateLimit(cfg config.RateLimitConfig) []echo.MiddlewareFunc {
	return []echo.MiddlewareFunc{
		rateLimiter(float64(cfg.LoginPerMinute)/60.0, cfg.LoginPerMinute),
		rateLimiter(float64(cfg.LoginPerHour)/3600.0, cfg.LoginPerHour),
	}
}

func rateLimiter(perSecond float64, burst int) echo.MiddlewareFunc {
	return echomw.RateLimiterWithConfig(echomw.RateLimiterConfig{
		Store: echomw.NewRateLimiterMemoryStoreWithConfig(
			echomw.RateLimiterMemoryStoreConfig{
				Rate:      rate.Limit(perSecond),
				Burst:     burst,
				ExpiresIn: time.Hour,
			},
		),
		IdentifierExtractor: func(c echo.Context) (string, error) {
			// Keyed by source address: the point is to slow one attacker, not to throttle a
			// household sharing the appliance.
			return c.RealIP(), nil
		},
		ErrorHandler: func(c echo.Context, err error) error {
			return apierr.Internal(err)
		},
		DenyHandler: func(c echo.Context, identifier string, err error) error {
			return apierr.New(http.StatusTooManyRequests, apierr.CodeRateLimited,
				"Too many attempts. Try again later.")
		},
	})
}
