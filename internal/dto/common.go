// Package dto holds the request and response types that form the API contract.
//
// DTOs are deliberately separate from internal/models (CLAUDE.md 10): the contract stays stable
// independently of schema changes, and a handler can never leak a credential field by returning a
// GORM struct. Nothing in this package may import internal/models — the conversion lives in the
// handler that owns the domain, one direction only.
package dto

import "time"

// ListResponse is the envelope for every list endpoint (CLAUDE.md 8).
type ListResponse[T any] struct {
	Data   []T `json:"data"`
	Total  int `json:"total"`
	Limit  int `json:"limit"`
	Offset int `json:"offset"`
}

// NewListResponse builds the envelope, normalising a nil slice to an empty array so clients always
// receive `[]` rather than `null`.
func NewListResponse[T any](data []T, total, limit, offset int) ListResponse[T] {
	if data == nil {
		data = []T{}
	}
	return ListResponse[T]{Data: data, Total: total, Limit: limit, Offset: offset}
}

// Pagination limits. A caller may ask for more than MaxLimit; it is clamped rather than rejected,
// because a security appliance should degrade rather than fail on an over-eager client.
const (
	DefaultLimit = 50
	MaxLimit     = 500
)

// Page is the shared pagination query binding.
type Page struct {
	Limit  int `query:"limit" validate:"omitempty,min=1"`
	Offset int `query:"offset" validate:"omitempty,min=0"`
}

// Normalize applies the defaults and clamps. Always call it before using the values.
func (p *Page) Normalize() {
	if p.Limit <= 0 {
		p.Limit = DefaultLimit
	}
	if p.Limit > MaxLimit {
		p.Limit = MaxLimit
	}
	if p.Offset < 0 {
		p.Offset = 0
	}
}

// Timestamp formats a time for the wire: UTC, RFC3339 (CLAUDE.md 8).
func Timestamp(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}

// TimestampPtr formats an optional time, returning nil for a nil input so the field is omitted
// rather than rendered as a zero date.
func TimestampPtr(t *time.Time) *string {
	if t == nil {
		return nil
	}
	s := Timestamp(*t)
	return &s
}

// MessageResponse is the acknowledgement returned by actions with no resource to represent.
type MessageResponse struct {
	Message string `json:"message"`
}

// OK is the conventional acknowledgement body.
func OK(message string) MessageResponse {
	return MessageResponse{Message: message}
}
