// Package middleware holds SecurityHub's own Echo middleware.
//
// Echo's own middleware package is always imported as echomw to keep the two apart
// (DECISIONS.md C2).
package middleware

import (
	"github.com/labstack/echo/v4"

	"security-hub/internal/auth"
	"security-hub/internal/models"
)

// Context keys. Values are set by Authenticated and read by every downstream middleware and
// handler; nothing else may write them.
//
// The keys are unexported strings with a package prefix so no other package can set a principal
// on the context and thereby forge an identity.
const (
	ctxKeyPrincipal = "securityhub.principal"
	ctxKeySession   = "securityhub.session"
	ctxKeyRequestID = "securityhub.request_id"
)

// Principal is the authenticated identity for the current request.
//
// Permissions are resolved from the role at authentication time and carried here for convenience,
// but they are never authority in themselves: RequirePermission re-resolves from the role, so a
// stale or tampered copy cannot widen access (CLAUDE.md 6.3).
type Principal struct {
	UserID    string
	Username  string
	Role      models.Role
	SessionID string

	// MustChangePassword is carried so the UI can force the change immediately after login. It is
	// not enforced here: blocking every route until the password changes would also block the
	// password-change endpoint itself.
	MustChangePassword bool
}

// Can reports whether the principal's role grants perm. It delegates to the code-held matrix
// rather than consulting anything request-scoped.
func (p Principal) Can(perm auth.Permission) bool {
	return auth.HasPermission(p.Role, perm)
}

// SetPrincipal attaches the authenticated identity. Called only by Authenticated.
func SetPrincipal(c echo.Context, p Principal) {
	c.Set(ctxKeyPrincipal, p)
}

// PrincipalFrom returns the authenticated identity, if any. The second result is false on
// unauthenticated routes — callers must not assume a principal exists.
func PrincipalFrom(c echo.Context) (Principal, bool) {
	p, ok := c.Get(ctxKeyPrincipal).(Principal)
	return p, ok
}

// SetSession attaches the live session row. Called only by Authenticated.
func SetSession(c echo.Context, s *models.Session) {
	c.Set(ctxKeySession, s)
}

// SessionFrom returns the live session. CSRF validation needs it to derive the expected token
// (DECISIONS.md A14), which is why it is carried separately from the Principal.
func SessionFrom(c echo.Context) (*models.Session, bool) {
	s, ok := c.Get(ctxKeySession).(*models.Session)
	return s, ok && s != nil
}

// SetRequestID attaches the correlation ID for this request.
func SetRequestID(c echo.Context, id string) {
	c.Set(ctxKeyRequestID, id)
}

// RequestIDFrom returns the correlation ID, or "" before RequestID middleware has run.
func RequestIDFrom(c echo.Context) string {
	id, _ := c.Get(ctxKeyRequestID).(string)
	return id
}

// ActorFrom builds an auth.Actor from the request context. On an unauthenticated route the actor
// fields are nil or empty, which is exactly what the audit log records for a failed login or a
// system action (CLAUDE.md 6.4).
//
// The type belongs to internal/auth rather than here so the service layer can name an actor without
// importing HTTP middleware.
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
