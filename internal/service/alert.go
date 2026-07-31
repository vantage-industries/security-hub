package service

import (
	"context"
	"errors"
	"fmt"

	"gorm.io/gorm"

	"security-hub/internal/auth"
	"security-hub/internal/database"
	"security-hub/internal/models"
	"security-hub/internal/repository"
)

// AlertService covers detection events and the quarantine views built on them.
type AlertService struct {
	deps           Deps
	classification *ClassificationService
}

func NewAlertService(deps Deps, classification *ClassificationService) *AlertService {
	return &AlertService{deps: deps, classification: classification}
}

var (
	ErrAlertNotFound       = errors.New("alert not found")
	ErrNotInQuarantine     = errors.New("device is not in quarantine")
	ErrAlreadyAcknowledged = errors.New("alert is already acknowledged")
)

func (s *AlertService) List(ctx context.Context, filter repository.AlertFilter, limit, offset int) ([]models.Alert, int64, error) {
	return repository.ListAlerts(s.deps.DB.WithContext(ctx), filter, limit, offset)
}

func (s *AlertService) Get(ctx context.Context, id uint) (models.Alert, error) {
	alert, err := repository.GetAlert(s.deps.DB.WithContext(ctx), id)
	if err != nil {
		return models.Alert{}, translateNotFound(err, ErrAlertNotFound)
	}
	return alert, nil
}

func (s *AlertService) ListForDevice(ctx context.Context, deviceID string, limit, offset int) ([]models.Alert, int64, error) {
	return repository.ListDeviceAlerts(s.deps.DB.WithContext(ctx), deviceID, limit, offset)
}

// Acknowledge marks an alert as seen by a named operator.
//
// Re-acknowledging is refused rather than treated as idempotent: the acknowledgement records *who*
// took responsibility and when, and silently overwriting that would erase the first operator's
// name from the trail.
func (s *AlertService) Acknowledge(ctx context.Context, id uint, actor auth.Actor) error {
	return database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		alert, err := repository.GetAlert(tx, id)
		if err != nil {
			return translateNotFound(err, ErrAlertNotFound)
		}
		if alert.Acknowledged {
			return ErrAlreadyAcknowledged
		}

		by := derefOrEmpty(actor.UserID)
		if err := repository.AcknowledgeAlert(tx, id, by, nowUTC()); err != nil {
			return translateNotFound(err, ErrAlertNotFound)
		}

		_, err = s.deps.Audit.Append(txCtx, tx, auth.Entry{
			Action: "alert.acknowledge", ResourceType: "alert", ResourceID: fmt.Sprint(id),
			Result: models.AuditSuccess,
		}.WithActor(actor))
		return err
	})
}

// MarkFalsePositive records that a detection was wrong. It is a separate permission from
// acknowledgement (CLAUDE.md 6.3) because it suppresses a signal rather than merely noting it.
func (s *AlertService) MarkFalsePositive(ctx context.Context, id uint, actor auth.Actor) error {
	return database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		if _, err := repository.GetAlert(tx, id); err != nil {
			return translateNotFound(err, ErrAlertNotFound)
		}
		if err := repository.MarkFalsePositive(tx, id); err != nil {
			return translateNotFound(err, ErrAlertNotFound)
		}
		_, err := s.deps.Audit.Append(txCtx, tx, auth.Entry{
			Action: "alert.false_positive", ResourceType: "alert", ResourceID: fmt.Sprint(id),
			Result: models.AuditSuccess,
		}.WithActor(actor))
		return err
	})
}

// ListQuarantine backs GET /quarantine: everything in VLAN 5, whoever put it there
// (DECISIONS.md A22).
func (s *AlertService) ListQuarantine(ctx context.Context, limit, offset int) ([]models.Device, int64, error) {
	return repository.ListQuarantine(s.deps.DB.WithContext(ctx), limit, offset)
}

// Release moves a device out of quarantine into a target segment.
//
// It is a reclassification, so it goes through the same service as onboarding and automatic
// isolation — the release path must not become a fourth copy of the move (CLAUDE.md 8).
func (s *AlertService) Release(ctx context.Context, deviceID string, targetVLANID uint, actor auth.Actor) (ClassifyResult, error) {
	device, err := repository.GetDevice(s.deps.DB.WithContext(ctx), deviceID)
	if err != nil {
		return ClassifyResult{}, translateNotFound(err, ErrDeviceNotFound)
	}
	if device.VLANID != models.VLANQuarantine {
		return ClassifyResult{}, ErrNotInQuarantine
	}

	approved := models.OnboardingApproved
	return s.classification.Classify(ctx, ClassifyRequest{
		DeviceID:        deviceID,
		TargetVLANID:    targetVLANID,
		By:              models.ByUser,
		Actor:           actor,
		OnboardingState: &approved,
		AuditAction:     "quarantine.release",
	})
}

// AutoQuarantine isolates a device the IDS has flagged.
//
// This is the reuse CLAUDE.md 8 calls for: identical to a user-initiated move except that
// ClassifiedBy is ids_quarantine and the actor is null, which is how the audit trail distinguishes
// "an operator did this" from "the appliance did this on its own" (CLAUDE.md 6.4).
func (s *AlertService) AutoQuarantine(ctx context.Context, deviceID string, alertID uint, reason string) (ClassifyResult, error) {
	result, err := s.classification.Classify(ctx, ClassifyRequest{
		DeviceID:     deviceID,
		TargetVLANID: models.VLANQuarantine,
		By:           models.ByIDSQuarantine,
		Actor:        auth.SystemActor(),
		AuditAction:  "quarantine.auto",
		Reason:       reason,
	})
	if err != nil {
		return result, err
	}

	// Link the alert to the isolation it caused, so the UI can explain why a device moved.
	if err := s.deps.DB.WithContext(ctx).Model(&models.Alert{}).
		Where("id = ?", alertID).
		Update("auto_quarantined", true).Error; err != nil {
		return result, fmt.Errorf("flag alert as auto-quarantining: %w", err)
	}
	return result, nil
}
