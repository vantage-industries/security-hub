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

// Accountability — the "second A" that most implementations skip (CLAUDE.md 6.4).
//
// Two properties make this more than a log table. The chain makes tampering detectable: each
// record's hash covers the previous record's hash, so editing or removing any entry invalidates
// every entry after it. And redaction is allow-list based, so a field nobody thought about cannot
// leak into Details by default (CLAUDE.md 13.14).

// fieldSep separates fields in the hash preimage. Unit Separator is used rather than a printable
// character because it cannot occur in any of the values being joined — otherwise a username
// containing the separator could be crafted to produce the same preimage as a different record,
// and two distinct histories would share a hash.
const fieldSep = "\x1f"

// ErrChainBroken reports a verification failure. BrokenAtID names the first inconsistent record.
type ErrChainBroken struct {
	BrokenAtID uint
	Reason     string
}

func (e *ErrChainBroken) Error() string {
	return fmt.Sprintf("audit chain broken at id %d: %s", e.BrokenAtID, e.Reason)
}

// ComputeHash derives the hash for one record, per CLAUDE.md 6.4:
//
//	SHA-256(ID || Timestamp || ActorUserID || Action || ResourceType || ResourceID || Result ||
//	        Details || PrevHash)
//
// Every value is rendered in a fixed textual form so the preimage survives a round-trip through
// SQLite. Timestamps are normalised to UTC with nanosecond precision; nil pointers render as the
// empty string; Details is used verbatim, never re-marshalled (DECISIONS.md A31).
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

// Appender writes audit records, maintaining the chain.
//
// The mutex serialises the read-last-then-insert sequence. Without it two concurrent appends could
// both read the same predecessor and write two records claiming the same PrevHash, forking the
// chain — and a forked chain fails verification even though nothing was tampered with.
type Appender struct {
	mu sync.Mutex
}

// NewAppender returns an Appender. One per process: the mutex is what serialises the chain, so a
// second instance would defeat it.
func NewAppender() *Appender {
	return &Appender{}
}

// Actor identifies who performed an action.
//
// It lives in this package because accountability is this package's concern, and because the
// service layer needs to name an actor without importing HTTP middleware. A nil UserID is a system
// or unauthenticated action — an expired session, a failed login, or the IDS quarantining a device
// on its own — which CLAUDE.md 6.4 records with a null actor rather than inventing one.
type Actor struct {
	UserID    *string
	Username  string
	Role      string
	SessionID *string
	IPAddress string
	UserAgent string
}

// SystemActor is the actor for actions the appliance takes by itself, such as automatic
// quarantine (CLAUDE.md 6.4 lists quarantine.auto with a null actor).
func SystemActor() Actor { return Actor{} }

// WithActor returns a copy of e carrying a's identity.
func (e Entry) WithActor(a Actor) Entry {
	e.ActorUserID = a.UserID
	e.ActorUsername = a.Username
	e.ActorRole = a.Role
	e.SessionID = a.SessionID
	e.IPAddress = a.IPAddress
	e.UserAgent = a.UserAgent
	return e
}

// Entry is the caller-supplied part of an audit record. ID, Timestamp, PrevHash and Hash are
// assigned by Append — a caller must not be able to choose its own position in the chain.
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

// Append writes one record inside the caller's transaction.
//
// db must be the transaction handle when one is open. The database is opened with
// SetMaxOpenConns(1), so acquiring a different handle here would deadlock against the caller's own
// transaction rather than fail (DECISIONS.md A38) — which is why this takes a handle instead of
// holding one.
//
// The ID is assigned explicitly rather than by SQLite. The hash covers the ID, so letting the
// database assign it would force an UPDATE after insert, contradicting the append-only rule the
// chain depends on (DECISIONS.md A31).
func (a *Appender) Append(ctx context.Context, db *gorm.DB, e Entry) (*models.AuditLog, error) {
	if e.Action == "" {
		return nil, errors.New("audit: Action is required")
	}
	if !e.Result.Valid() {
		return nil, fmt.Errorf("audit: invalid result %q", e.Result)
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	var last models.AuditLog
	err := db.WithContext(ctx).Order("id DESC").Limit(1).Take(&last).Error
	switch {
	case err == nil:
	case errors.Is(err, gorm.ErrRecordNotFound):
		last = models.AuditLog{ID: 0, Hash: models.GenesisPrevHash}
	default:
		return nil, fmt.Errorf("audit: read chain head: %w", err)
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

// VerifyChain walks the whole chain in ID order and reports the first inconsistency.
//
// This backs GET /audit/verify (CLAUDE.md 13.9). It reads in batches so the memory cost does not
// grow with a year of retained history.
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
			// A gap means a record was deleted. The remaining hashes would still chain to each
			// other, so only the ID sequence reveals it.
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

// Allow-lists for audit Details, by resource type (DECISIONS.md A40).
//
// An allow-list, never a deny-list. A deny-list protects only the fields somebody remembered to
// name, so adding a credential field to a model would silently start logging it. With an
// allow-list the new field is invisible until someone deliberately adds it here — the failure mode
// is an incomplete audit entry rather than a leaked secret (CLAUDE.md 6.4, 13.14).
var detailAllowLists = map[string][]string{
	"device": {
		"display_name", "notes", "vlan_id", "classification", "classified_by",
		"is_active", "onboarding_state", "psk_id",
	},
	"user": {
		"username", "email", "full_name", "role", "status", "must_change_password",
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

// AllowedFields returns the loggable field names for a resource type. An unknown type allows
// nothing, so a new resource logs an empty diff until its allow-list is declared — visible, but
// never leaky.
func AllowedFields(resourceType string) []string {
	return detailAllowLists[resourceType]
}

// DiffMap computes the allowed change set as a map, for callers that need to embed it alongside
// other detail fields rather than serialise it on its own.
//
// before and after are maps of field name to value; the caller builds them from the model, naming
// fields explicitly. Reflecting over a whole struct is forbidden: it is exactly how a field added
// later ends up in the audit log without anyone deciding it should be.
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

// Diff renders a before/after change set as canonical JSON, keeping only allowed fields.
func Diff(resourceType string, before, after map[string]any) (string, error) {
	changes := DiffMap(resourceType, before, after)
	if len(changes) == 0 {
		return "{}", nil
	}
	return CanonicalJSON(map[string]any{"changes": changes})
}

// DeniedDetails records an authorization failure, naming the permission that was required.
// CLAUDE.md 13.6 requires the required permission to appear in the audit entry.
func DeniedDetails(required Permission, method, path string) (string, error) {
	return CanonicalJSON(map[string]any{
		"required_permission": string(required),
		"method":              method,
		"path":                path,
	})
}

// CanonicalJSON marshals a value to a byte-stable JSON string.
//
// Byte stability matters because the result is hashed. Two settings are not defaults and are the
// whole point of this function: HTML escaping is disabled, so a user agent or hostname containing
// '&' does not serialise two different ways depending on the encoder; and the trailing newline
// Encoder appends is trimmed. Map keys are already sorted by encoding/json, and struct fields
// follow declaration order, so neither needs handling here (DECISIONS.md A31).
func CanonicalJSON(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", fmt.Errorf("audit: canonical json: %w", err)
	}
	return strings.TrimRight(buf.String(), "\n"), nil
}

// equalJSON compares two values by their canonical form, so 1 and 1.0 — which arrive differently
// depending on whether a value came from Go or from a JSON round-trip — are not reported as a
// change.
func equalJSON(a, b any) bool {
	ja, errA := CanonicalJSON(a)
	jb, errB := CanonicalJSON(b)
	if errA != nil || errB != nil {
		return false
	}
	return ja == jb
}
