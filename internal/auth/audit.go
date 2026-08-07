package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"gorm.io/gorm"

	"security-hub/internal/models"
)

const fieldSep = "\x1f"

type ErrChainBroken struct {
	BrokenAtID uint
	Reason     string
}

func (e *ErrChainBroken) Error() string {
	return fmt.Sprintf("audit chain broken at id %d: %s", e.BrokenAtID, e.Reason)
}

func ComputeHash(e models.AuditLog) string {
	parts := []string{
		strconv.FormatUint(uint64(e.ID), 10),
		e.Timestamp.UTC().Format(time.RFC3339Nano),
		derefString(e.ActorUserID),
		e.Action,
		e.ResourceType,
		e.ResourceID,
		string(e.Result),
		e.Details,
		e.PrevHash,
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, fieldSep)))
	return hex.EncodeToString(sum[:])
}

func derefString(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

type Appender struct {
	mu sync.Mutex
}

func NewAppender() *Appender {
	return &Appender{}
}

type Actor struct {
	UserID    *string
	Username  string
	Role      string
	SessionID *string
	IPAddress string
	UserAgent string
}

func SystemActor() Actor { return Actor{} }

func (e Entry) WithActor(a Actor) Entry {
	e.ActorUserID = a.UserID
	e.ActorUsername = a.Username
	e.ActorRole = a.Role
	e.SessionID = a.SessionID
	e.IPAddress = a.IPAddress
	e.UserAgent = a.UserAgent
	return e
}

type Entry struct {
	ActorUserID   *string
	ActorUsername string
	ActorRole     string
	SessionID     *string
	Action        string
	ResourceType  string
	ResourceID    string
	Result        models.AuditResult
	IPAddress     string
	UserAgent     string
	Details       string
}

func (a *Appender) Append(ctx context.Context, db *gorm.DB, e Entry) (*models.AuditLog, error) {
	if e.Action == "" {
		return nil, errors.New("audit: Action is required")
	}
	if !e.Result.Valid() {
		return nil, fmt.Errorf("audit: invalid result %q", e.Result)
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	// Find rather than Take: an empty chain is the expected state of every appliance's first
	// audited action, and Take reports it as ErrRecordNotFound, which the GORM logger prints as
	// an error while the appliance is doing nothing wrong.
	var last models.AuditLog
	if err := db.WithContext(ctx).Order("id DESC").Limit(1).Find(&last).Error; err != nil {
		return nil, fmt.Errorf("audit: read chain head: %w", err)
	}
	if last.ID == 0 {
		last.Hash = models.GenesisPrevHash
	}

	entry := models.AuditLog{
		ID:            last.ID + 1,
		Timestamp:     time.Now().UTC(),
		ActorUserID:   e.ActorUserID,
		ActorUsername: e.ActorUsername,
		ActorRole:     e.ActorRole,
		SessionID:     e.SessionID,
		Action:        e.Action,
		ResourceType:  e.ResourceType,
		ResourceID:    e.ResourceID,
		Result:        e.Result,
		IPAddress:     e.IPAddress,
		UserAgent:     e.UserAgent,
		Details:       e.Details,
		PrevHash:      last.Hash,
	}
	entry.Hash = ComputeHash(entry)

	if err := db.WithContext(ctx).Create(&entry).Error; err != nil {
		return nil, fmt.Errorf("audit: append: %w", err)
	}
	return &entry, nil
}

func VerifyChain(ctx context.Context, db *gorm.DB) error {
	const batchSize = 500

	var (
		prevHash = models.GenesisPrevHash
		prevID   uint
	)

	for {
		var batch []models.AuditLog
		err := db.WithContext(ctx).
			Where("id > ?", prevID).
			Order("id ASC").
			Limit(batchSize).
			Find(&batch).Error
		if err != nil {
			return fmt.Errorf("audit: read chain: %w", err)
		}
		if len(batch) == 0 {
			return nil
		}

		for _, entry := range batch {
			if entry.ID != prevID+1 {
				return &ErrChainBroken{
					BrokenAtID: entry.ID,
					Reason:     fmt.Sprintf("expected id %d, found %d: a record is missing", prevID+1, entry.ID),
				}
			}
			if entry.PrevHash != prevHash {
				return &ErrChainBroken{
					BrokenAtID: entry.ID,
					Reason:     "prev_hash does not match the preceding record",
				}
			}
			if got := ComputeHash(entry); got != entry.Hash {
				return &ErrChainBroken{
					BrokenAtID: entry.ID,
					Reason:     "record contents do not match its stored hash",
				}
			}
			prevID, prevHash = entry.ID, entry.Hash
		}
	}
}

var detailAllowLists = map[string][]string{
	"device": {
		"display_name", "notes", "vlan_id", "classification", "classified_by",
		"is_active", "onboarding_state", "psk_id",
	},
	"user": {
		"username", "email", "full_name", "role", "status", "must_change_password", "is_locked",
	},
	"vlan": {
		"display_name", "client_isolation", "policy_profile_id",
	},
	"firewall_rule": {
		"scope", "vlan_id", "device_id", "origin", "origin_ref", "priority", "direction",
		"protocol", "dst_zone", "dst_ip", "dst_port", "dst_domain", "action", "expires_at",
		"enabled", "comment",
	},
	"wifi": {
		"ssid", "security_mode", "pmf_enabled", "pmf_required", "min_psk_entropy",
		"channel", "band",
	},
	"session": {"revoked_reason"},
	"alert":   {"acknowledged", "is_false_positive"},
	"dns":     {"is_trusted", "is_blocked"},
	"system":  {"generation", "rule_count"},
}

func AllowedFields(resourceType string) []string {
	return detailAllowLists[resourceType]
}

func DiffMap(resourceType string, before, after map[string]any) map[string]any {
	allowed := AllowedFields(resourceType)
	if len(allowed) == 0 {
		return map[string]any{}
	}

	changes := make(map[string]any)
	for _, field := range allowed {
		oldVal, hadOld := before[field]
		newVal, hadNew := after[field]
		if !hadOld && !hadNew {
			continue
		}
		if hadOld && hadNew && equalJSON(oldVal, newVal) {
			continue
		}
		changes[field] = map[string]any{"from": oldVal, "to": newVal}
	}
	return changes
}

func Diff(resourceType string, before, after map[string]any) (string, error) {
	changes := DiffMap(resourceType, before, after)
	if len(changes) == 0 {
		return "{}", nil
	}
	return CanonicalJSON(map[string]any{"changes": changes})
}

func DeniedDetails(required Permission, method, path string) (string, error) {
	return CanonicalJSON(map[string]any{
		"required_permission": string(required),
		"method":              method,
		"path":                path,
	})
}

func CanonicalJSON(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", fmt.Errorf("audit: canonical json: %w", err)
	}
	return strings.TrimRight(buf.String(), "\n"), nil
}

func equalJSON(a, b any) bool {
	ja, errA := CanonicalJSON(a)
	jb, errB := CanonicalJSON(b)
	if errA != nil || errB != nil {
		return false
	}
	return ja == jb
}
