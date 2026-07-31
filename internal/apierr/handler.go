package apierr

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/labstack/echo/v4"
)

// HTTPErrorHandler renders every error through the CLAUDE.md 10 envelope.
//
// Installing this is not cosmetic. Echo's default handler emits {"message": "..."} and is what
// answers bind failures, 404s, 405s and body-limit rejections — precisely the paths no handler
// test covers. Without it the API would advertise one error contract and serve another on the
// edges. It also stops Echo echoing internal error text: for anything that is not a deliberate
// *Error we log the detail and return an opaque 500.
func HTTPErrorHandler(logger *slog.Logger) echo.HTTPErrorHandler {
	return func(err error, c echo.Context) {
		if c.Response().Committed {
			return
		}

		apiErr := translate(err)

		if apiErr.Status >= http.StatusInternalServerError {
			logger.Error("request failed",
				"method", c.Request().Method,
				"path", c.Path(),
				"status", apiErr.Status,
				"code", apiErr.Code,
				"error", err.Error(),
			)
		}

		if c.Request().Method == http.MethodHead {
			_ = c.NoContent(apiErr.Status)
			return
		}
		if writeErr := c.JSON(apiErr.Status, apiErr.Body()); writeErr != nil {
			logger.Error("failed to write error response", "error", writeErr)
		}
	}
}

func translate(err error) *Error {
	if e, ok := As(err); ok {
		return e
	}

	var he *echo.HTTPError
	if errors.As(err, &he) {
		return fromEcho(he)
	}

	return Internal(err)
}

// fromEcho maps Echo's own errors onto our codes. The message is deliberately not taken from
// he.Message: for a bind failure that string can quote request content, which may include a
// password or a token (CLAUDE.md 13.14).
func fromEcho(he *echo.HTTPError) *Error {
	switch he.Code {
	case http.StatusNotFound:
		return NotFound(CodeNotFound, "The requested resource does not exist.")
	case http.StatusMethodNotAllowed:
		return New(http.StatusMethodNotAllowed, CodeMethodNotAllowed,
			"That method is not allowed on this resource.")
	case http.StatusRequestEntityTooLarge:
		return New(http.StatusRequestEntityTooLarge, CodePayloadTooLarge,
			"The request body is too large.")
	case http.StatusTooManyRequests:
		return New(http.StatusTooManyRequests, CodeRateLimited,
			"Too many requests. Try again later.")
	case http.StatusUnsupportedMediaType:
		return BadRequest(CodeInvalidRequest, "Unsupported content type.")
	case http.StatusBadRequest:
		return BadRequest(CodeInvalidRequest, "The request body could not be parsed.")
	case http.StatusUnauthorized:
		return New(http.StatusUnauthorized, CodeUnauthenticated, "Authentication is required.")
	case http.StatusForbidden:
		return Forbidden(CodePermissionDenied, "You do not have permission to perform this action.")
	default:
		if he.Code >= http.StatusInternalServerError {
			return Internal(he)
		}
		return New(he.Code, CodeInvalidRequest, http.StatusText(he.Code))
	}
}
