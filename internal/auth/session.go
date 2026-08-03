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

const (
	SessionCookieName = "sh_session"
	CSRFHeaderName    = "X-CSRF-Token"
	sessionTokenBytes = 32
)

var (
	ErrSessionExpired = errors.New("session expired")
	ErrSessionRevoked = errors.New("session revoked")
	ErrCSRFMismatch   = errors.New("csrf token mismatch")
)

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

type NewSession struct {
	Session   models.Session
	Token     string
	CSRFToken string
}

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
	session.ID = newUUID()

	csrf, err := m.DeriveCSRFToken(ctx, session.ID, session.CSRFEpoch)
	if err != nil {
		return NewSession{}, err
	}
	session.CSRFTokenHash = HashToken(csrf)

	return NewSession{Session: session, Token: token, CSRFToken: csrf}, nil
}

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

func (m *SessionManager) Validate(session models.Session, t time.Time) (refreshedIdle time.Time, err error) {
	if session.RevokedAt != nil {
		return time.Time{}, ErrSessionRevoked
	}
	if !session.IdleExpiresAt.After(t) || !session.AbsoluteExpiresAt.After(t) {
		return time.Time{}, ErrSessionExpired
	}
	next := t.Add(m.idle)
	if next.After(session.AbsoluteExpiresAt) {
		next = session.AbsoluteExpiresAt
	}
	return next, nil
}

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

func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return fmt.Sprintf("%x", sum)
}

func GenerateToken(n int) (string, error) {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func newUUID() string { return uuid.NewString() }
