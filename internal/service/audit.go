package service

import (
	"context"
	"errors"

	"security-hub/internal/auth"
	"security-hub/internal/models"
	"security-hub/internal/repository"
)

// AuditService is read-only by construction.
//
// There is no Append here, and no update or delete anywhere. Appending belongs to auth.Appender,
// which owns the chain end to end — reading the head, assigning the ID, computing the hash and
// inserting, all under one lock. A second write path into audit_logs would be a second way to
// order the chain, which is the one thing a tamper-evident log cannot have (CLAUDE.md 6.4).
type AuditService struct {
	deps Deps
}

func NewAuditService(deps Deps) *AuditService { return &AuditService{deps: deps} }

func (s *AuditService) List(ctx context.Context, filter repository.AuditFilter, limit, offset int) ([]models.AuditLog, int64, error) {
	return repository.ListAuditLogs(s.deps.DB.WithContext(ctx), filter, limit, offset)
}

// VerifyResult reports chain integrity for GET /audit/verify.
type VerifyResult struct {
	Valid      bool   `json:"valid"`
	BrokenAtID *uint  `json:"broken_at_id,omitempty"`
	Reason     string `json:"reason,omitempty"`
	Checked    int    `json:"checked"`
}

// Verify walks the chain and reports the first inconsistent record.
//
// Editing or deleting any row breaks every hash after it, so the first mismatch is the earliest
// point tampering could have occurred — which is the useful thing to report. A caller that only
// learned "invalid" would have to scan the table by hand to find where.
func (s *AuditService) Verify(ctx context.Context) (VerifyResult, error) {
	db := s.deps.DB.WithContext(ctx)

	var total int64
	if err := db.Model(&models.AuditLog{}).Count(&total).Error; err != nil {
		return VerifyResult{}, err
	}

	err := auth.VerifyChain(ctx, db)
	if err == nil {
		return VerifyResult{Valid: true, Checked: int(total)}, nil
	}

	if broken, ok := errors.AsType[*auth.ErrChainBroken](err); ok {
		return VerifyResult{
			Valid:      false,
			BrokenAtID: &broken.BrokenAtID,
			Reason:     broken.Reason,
			Checked:    int(total),
		}, nil
	}
	// A genuine read failure is not a verification result — reporting it as "invalid" would
	// misrepresent a database problem as evidence of tampering.
	return VerifyResult{}, err
}
