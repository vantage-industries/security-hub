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

type OnboardingService struct {
	deps           Deps
	classification *ClassificationService
}

func NewOnboardingService(deps Deps, classification *ClassificationService) *OnboardingService {
	return &OnboardingService{deps: deps, classification: classification}
}

var ErrNotPendingOnboarding = errors.New("device is not pending onboarding")

func (s *OnboardingService) ListPending(ctx context.Context, limit, offset int) ([]models.Device, int64, error) {
	return repository.ListPendingOnboarding(s.deps.DB.WithContext(ctx), limit, offset)
}

type ApproveRequest struct {
	DeviceID     string
	TargetVLANID uint
	DisplayName  string
	Actor        auth.Actor
}

func (s *OnboardingService) Approve(ctx context.Context, req ApproveRequest) (ClassifyResult, error) {
	if err := s.assertPending(ctx, req.DeviceID); err != nil {
		return ClassifyResult{}, err
	}

	approved := models.OnboardingApproved
	var name *string
	if req.DisplayName != "" {
		name = &req.DisplayName
	}

	return s.classification.Classify(ctx, ClassifyRequest{
		DeviceID:        req.DeviceID,
		TargetVLANID:    req.TargetVLANID,
		By:              models.ByUser,
		Actor:           req.Actor,
		DisplayName:     name,
		OnboardingState: &approved,
		AuditAction:     "onboarding.approve",
	})
}

func (s *OnboardingService) Reject(ctx context.Context, deviceID string, actor auth.Actor) error {
	if err := s.assertPending(ctx, deviceID); err != nil {
		return err
	}

	err := database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		device, err := repository.GetDevice(tx, deviceID)
		if err != nil {
			return translateNotFound(err, ErrDeviceNotFound)
		}

		if err := repository.SetOnboardingState(tx, deviceID, models.OnboardingRejected); err != nil {
			return fmt.Errorf("set onboarding state: %w", err)
		}

		if err := s.revokePSK(txCtx, tx, device, "onboarding_rejected"); err != nil {
			return err
		}

		if err := repository.SoftDelete(tx, deviceID); err != nil {
			return fmt.Errorf("withdraw rejected device: %w", err)
		}
		if _, err := repository.BumpDesiredFirewallGeneration(tx); err != nil {
			return fmt.Errorf("bump desired firewall generation: %w", err)
		}

		details, err := auth.CanonicalJSON(map[string]any{
			"changes": auth.DiffMap("device",
				map[string]any{"onboarding_state": string(device.OnboardingState)},
				map[string]any{"onboarding_state": string(models.OnboardingRejected)}),
		})
		if err != nil {
			return err
		}
		_, err = s.deps.Audit.Append(txCtx, tx, auth.Entry{
			Action:       "onboarding.reject",
			ResourceType: "device",
			ResourceID:   deviceID,
			Result:       models.AuditSuccess,
			Details:      details,
		}.WithActor(actor))
		return err
	})
	if err != nil {
		return err
	}
	s.classification.rec.Kick()
	return nil
}

func (s *OnboardingService) assertPending(ctx context.Context, deviceID string) error {
	device, err := repository.GetDevice(s.deps.DB.WithContext(ctx), deviceID)
	if err != nil {
		return translateNotFound(err, ErrDeviceNotFound)
	}
	if device.VLANID != models.VLANQuarantine ||
		device.ClassifiedAt != nil ||
		device.OnboardingState != models.OnboardingPending ||
		!device.IsActive {
		return ErrNotPendingOnboarding
	}
	return nil
}

func (s *OnboardingService) revokePSK(ctx context.Context, tx *gorm.DB, device models.Device, reason string) error {
	if device.PSKID == nil {
		return nil
	}
	// The access point learns of the revocation through the reconciler, which renders the
	// wpa_psk_file from the PSKs still active in the database: a revoked credential is simply
	// absent from the next render. Calling hostapd here would put a file write and a daemon
	// reload inside the caller's transaction.
	if err := repository.RevokeDevicePSK(tx, *device.PSKID, reason, nowUTC()); err != nil &&
		!errors.Is(err, repository.ErrNotFound) {
		// A missing history row is tolerable — the device may predate PSK tracking — but a real
		// failure is not.
		return fmt.Errorf("record psk revocation: %w", err)
	}
	if err := repository.SetDevicePSKID(tx, device.ID, nil); err != nil {
		return fmt.Errorf("clear device psk: %w", err)
	}
	return nil
}

func translateNotFound(err error, domain error) error {
	if errors.Is(err, repository.ErrNotFound) {
		return domain
	}
	return fmt.Errorf("load: %w", err)
}
