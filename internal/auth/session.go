package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"security-hub/internal/models"
	"security-hub/internal/system"
)

// Sessions are server-side and opaque, not JWTs. For a security appliance immediate revocation
// matters more than statelessness, and a JWT would mean managing a signing key inside the Yocto
// image (CLAUDE.md 6.2).

const (
	// SessionCookieName is the cookie the token travels in: httpOnly, Secure, SameSite=Lax.
	SessionCookieName = "sh_session"

	// CSRFHeaderName is the header a state-changing request must carry.
	CSRFHeaderName = "X-CSRF-Token"

	// sessionTokenBytes is the raw token length. 32 bytes from crypto/rand is well beyond
	// guessing range and matches the setup token's strength.
	sessionTokenBytes = 32
)

var (
	ErrSessionExpired = errors.New("session expired")
	ErrSessionRevoked = errors.New("session revoked")
	ErrCSRFMismatch   = errors.New("csrf token mismatch")
)

// SessionManager mints, validates and rotates sessions.
//
// It holds a SecretProvider rather than raw key material so that internal/auth owns no OS or
// hardware concern — which is what keeps TODO(system) out of this package (CLAUDE.md 13.13,
// DECISIONS.md A17).
type SessionManager struct {
	secrets  system.SecretProvider
	idle     time.Duration
	absolute time.Duration
}

func NewSessionManager(secrets system.SecretProvider, idleMinutes, absoluteHours int) *SessionManager {
	return &SessionManager{
		secrets:  secrets,
		idle:     time.Duration(idleMinutes) * time.Minute,
		absolute: time.Duration(absoluteHours) * time.Hour,
	}
}

// NewSession describes a freshly minted session. The plaintext token and CSRF token exist only
// here and in the response — the database stores a hash of one and derives the other.
type NewSession struct {
	Session   models.Session
	Token     string
	CSRFToken string
}

// Issue mints a session for a user.
//
// Only the SHA-256 of the token is stored, the same discipline applied to passwords: a database
// disclosure must not hand over live sessions. SHA-256 rather than Argon2id is correct here —
// the token is 32 bytes of uniform randomness, so there is no low-entropy space to brute-force
// and no reason to pay a work factor on every request.
func (m *SessionManager) Issue(ctx context.Context, userID, ip, userAgent string) (NewSession, error) {
	raw := make([]byte, sessionTokenBytes)
	if _, err := rand.Read(raw); err != nil {
		return NewSession{}, fmt.Errorf("generate session token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw)

	now := time.Now().UTC()
	session := models.Session{
		UserID:            userID,
		TokenHash:         HashToken(token),
		CSRFEpoch:         1,
		IPAddress:         ip,
		UserAgent:         userAgent,
		CreatedAt:         now,
		LastActiveAt:      now,
		IdleExpiresAt:     now.Add(m.idle),
		AbsoluteExpiresAt: now.Add(m.absolute),
	}
	// The ID is needed to derive the CSRF token, and BeforeCreate would not run until insert, so
	// it is assigned here instead.
	session.ID = newUUID()

	csrf, err := m.DeriveCSRFToken(ctx, session.ID, session.CSRFEpoch)
	if err != nil {
		return NewSession{}, err
	}
	session.CSRFTokenHash = HashToken(csrf)

	return NewSession{Session: session, Token: token, CSRFToken: csrf}, nil
}

// DeriveCSRFToken computes the CSRF token for a session.
//
// CLAUDE.md 6.2 stores only a CSRF *hash*, but 6.5 requires GET /auth/session to return the token
// itself — and a hash cannot be reversed. Deriving it resolves that contradiction without ever
// putting a live token in the database (DECISIONS.md A14): the value is reproducible from the
// session ID, an epoch counter and a device-local key, so rotation is a counter bump and storage
// stays hash-only.
//
// The epoch is bound into the MAC, not merely appended to the output, so a token from a previous
// epoch cannot be replayed after a privilege change rotates it.
func (m *SessionManager) DeriveCSRFToken(ctx context.Context, sessionID string, epoch uint) (string, error) {
	key, err := m.secrets.DeviceKey(ctx, system.PurposeCSRFSigning)
	if err != nil {
		return "", fmt.Errorf("derive csrf key: %w", err)
	}

	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(sessionID))
	mac.Write([]byte{0x1f})
	var epochBytes [8]byte
	binary.BigEndian.PutUint64(epochBytes[:], uint64(epoch))
	mac.Write(epochBytes[:])

	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

// VerifyCSRFToken checks a presented token against the session it claims to belong to.
//
// The comparison is constant-time, and the token is bound to this specific session: a token minted
// for session A must not validate against session B. Echo's built-in CSRF middleware is a cookie
// double-submit with no session binding at all, which is why it is not used here
// (DECISIONS.md A30).
func (m *SessionManager) VerifyCSRFToken(ctx context.Context, session models.Session, presented string) error {
	if presented == "" {
		return ErrCSRFMismatch
	}
	expected, err := m.DeriveCSRFToken(ctx, session.ID, session.CSRFEpoch)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(expected), []byte(presented)) != 1 {
		return ErrCSRFMismatch
	}
	return nil
}

// Validate reports whether a session may authenticate a request at t, and returns the sliding
// idle deadline the caller should persist.
//
// Both timeouts are enforced: idle slides on activity, absolute does not. A session that stays
// busy forever must still end (CLAUDE.md 6.2).
func (m *SessionManager) Validate(session models.Session, t time.Time) (refreshedIdle time.Time, err error) {
	if session.RevokedAt != nil {
		return time.Time{}, ErrSessionRevoked
	}
	if !session.IdleExpiresAt.After(t) || !session.AbsoluteExpiresAt.After(t) {
		return time.Time{}, ErrSessionExpired
	}
	// The idle window slides, but never past the absolute deadline — otherwise a busy session
	// would quietly outlive its hard limit.
	next := t.Add(m.idle)
	if next.After(session.AbsoluteExpiresAt) {
		next = session.AbsoluteExpiresAt
	}
	return next, nil
}

// Rotate issues a new token for an existing session and bumps the CSRF epoch.
//
// CLAUDE.md 6.2 rotates on every privilege change — password change, role change, MFA enrolment —
// so a token captured before the change cannot be used after it. The session row is reused, which
// keeps its audit identity stable, but every credential on it changes.
func (m *SessionManager) Rotate(ctx context.Context, session *models.Session) (token, csrf string, err error) {
	raw := make([]byte, sessionTokenBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", "", fmt.Errorf("generate session token: %w", err)
	}
	token = base64.RawURLEncoding.EncodeToString(raw)

	session.TokenHash = HashToken(token)
	session.CSRFEpoch++

	csrf, err = m.DeriveCSRFToken(ctx, session.ID, session.CSRFEpoch)
	if err != nil {
		return "", "", err
	}
	session.CSRFTokenHash = HashToken(csrf)
	return token, csrf, nil
}

// HashToken is the storage form for session and setup tokens: SHA-256, hex-encoded.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return fmt.Sprintf("%x", sum)
}

// GenerateToken returns a URL-safe random token of n bytes, for the setup token and recovery codes.
func GenerateToken(n int) (string, error) {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// newUUID exists so session IDs are assigned before insert (the CSRF derivation needs the ID),
// while models.Session's BeforeCreate hook still covers any path that does not come through here.
func newUUID() string { return uuid.NewString() }
