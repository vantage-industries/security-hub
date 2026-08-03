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
func (s *AlertService) ListQuarantine(ctx context.Context, limit, offset int) ([]models.Device, int64, error) {
	return repository.ListQuarantine(s.deps.DB.WithContext(ctx), limit, offset)
}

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

	if err := s.deps.DB.WithContext(ctx).Model(&models.Alert{}).
		Where("id = ?", alertID).
		Update("auto_quarantined", true).Error; err != nil {
		return result, fmt.Errorf("flag alert as auto-quarantining: %w", err)
	}
	return result, nil
}
