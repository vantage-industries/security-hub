package dto

import (
	"time"

	"security-hub/internal/apierr"
)

type ErrorResponse = apierr.Body

type ListResponse[T any] struct {
	Data   []T `json:"data"`
	Total  int `json:"total"`
	Limit  int `json:"limit"`
	Offset int `json:"offset"`
}

func NewListResponse[T any](data []T, total, limit, offset int) ListResponse[T] {
	if data == nil {
		data = []T{}
	}
	return ListResponse[T]{Data: data, Total: total, Limit: limit, Offset: offset}
}

const (
	DefaultLimit = 50
	MaxLimit     = 500
)

type Page struct {
	Limit  int `query:"limit" validate:"omitempty,min=1"`
	Offset int `query:"offset" validate:"omitempty,min=0"`
}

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

func Timestamp(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}

func TimestampPtr(t *time.Time) *string {
	if t == nil {
		return nil
	}
	s := Timestamp(*t)
	return &s
}

type MessageResponse struct {
	Message string `json:"message"`
}

func OK(message string) MessageResponse {
	return MessageResponse{Message: message}
}
