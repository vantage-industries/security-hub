package middleware

import (
	"github.com/labstack/echo/v4"

	"security-hub/internal/auth"
	"security-hub/internal/models"
)

const (
	ctxKeyPrincipal = "securityhub.principal"
	ctxKeySession   = "securityhub.session"
	ctxKeyRequestID = "securityhub.request_id"
)

type Principal struct {
	UserID             string
	Username           string
	Role               models.Role
	SessionID          string
	MustChangePassword bool
}

func (p Principal) Can(perm auth.Permission) bool {
	return auth.HasPermission(p.Role, perm)
}

func SetPrincipal(c echo.Context, p Principal) {
	c.Set(ctxKeyPrincipal, p)
}

func PrincipalFrom(c echo.Context) (Principal, bool) {
	p, ok := c.Get(ctxKeyPrincipal).(Principal)
	return p, ok
}

func SetSession(c echo.Context, s *models.Session) {
	c.Set(ctxKeySession, s)
}

func SessionFrom(c echo.Context) (*models.Session, bool) {
	s, ok := c.Get(ctxKeySession).(*models.Session)
	return s, ok && s != nil
}

func SetRequestID(c echo.Context, id string) {
	c.Set(ctxKeyRequestID, id)
}

func RequestIDFrom(c echo.Context) string {
	id, _ := c.Get(ctxKeyRequestID).(string)
	return id
}

func ActorFrom(c echo.Context) auth.Actor {
	actor := auth.Actor{
		IPAddress: c.RealIP(),
		UserAgent: c.Request().UserAgent(),
	}
	if p, ok := PrincipalFrom(c); ok {
		userID := p.UserID
		actor.UserID = &userID
		actor.Username = p.Username
		actor.Role = string(p.Role)
		if p.SessionID != "" {
			sessionID := p.SessionID
			actor.SessionID = &sessionID
		}
	}
	return actor
}
