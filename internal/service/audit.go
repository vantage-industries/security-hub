package service

import (
	"context"
	"errors"

	"security-hub/internal/auth"
	"security-hub/internal/models"
	"security-hub/internal/repository"
)

type AuditService struct {
	deps Deps
}

func NewAuditService(deps Deps) *AuditService { return &AuditService{deps: deps} }

func (s *AuditService) List(ctx context.Context, filter repository.AuditFilter, limit, offset int) ([]models.AuditLog, int64, error) {
	return repository.ListAuditLogs(s.deps.DB.WithContext(ctx), filter, limit, offset)
}

type VerifyResult struct {
	Valid      bool   `json:"valid"`
	BrokenAtID *uint  `json:"broken_at_id,omitempty"`
	Reason     string `json:"reason,omitempty"`
	Checked    int    `json:"checked"`
}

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
	return VerifyResult{}, err
}
