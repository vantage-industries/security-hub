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

// OnboardingService implements the quarantine-first admission flow.
//
// It owns no state transition of its own. Approval is a reclassification with ClassifiedBy=user
// and an onboarding.approve audit action; rejection is the one genuinely distinct operation,
// because a rejected device is not moved anywhere — it stays in quarantine with its PSK revoked.
// CLAUDE.md 8 is explicit that the move itself must not be reimplemented per caller.
type OnboardingService struct {
	deps           Deps
	classification *ClassificationService
}

func NewOnboardingService(deps Deps, classification *ClassificationService) *OnboardingService {
	return &OnboardingService{deps: deps, classification: classification}
}

// ErrNotPendingOnboarding is returned when a device is not awaiting a decision — already approved,
// already rejected, or never in quarantine to begin with.
var ErrNotPendingOnboarding = errors.New("device is not pending onboarding")

// ListPending backs GET /onboarding/pending.
//
// Onboarding has no model of its own; it is a projection over Device, and :id is a Device UUID
// (DECISIONS.md A22). "Pending" is quarantine + never classified, which is what separates a device
// awaiting a human decision from one the IDS pulled back into quarantine — the IDS path sets
// ClassifiedAt, so it drops out of this list and shows up under GET /quarantine instead.
func (s *OnboardingService) ListPending(ctx context.Context, limit, offset int) ([]models.Device, int64, error) {
	return repository.ListPendingOnboarding(s.deps.DB.WithContext(ctx), limit, offset)
}

// ApproveRequest admits a device into a target segment.
type ApproveRequest struct {
	DeviceID     string
	TargetVLANID uint
	DisplayName  string
	Actor        auth.Actor
}

// Approve admits a pending device, delegating the whole move to the classification service.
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

// Reject refuses a device admission.
//
// The device is deliberately not moved: it is already in quarantine, and quarantine is where a
// refused device belongs. What changes is that its PSK is revoked, so it cannot reassociate and
// keep reappearing in the pending queue, and OnboardingState records the decision — without that
// field the device would surface as pending again on its next DHCP lease (DECISIONS.md A22).
func (s *OnboardingService) Reject(ctx context.Context, deviceID string, actor auth.Actor) error {
	if err := s.assertPending(ctx, deviceID); err != nil {
		return err
	}

	return database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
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
}

// assertPending refuses a decision on a device that is not awaiting one, so a replayed or
// mistargeted request cannot re-open a settled case.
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

// revokePSK retires a device's PSK, on the access point and in the database.
//
// Device.PSKID becomes NULL rather than "": the column is unique, and a not-null empty string
// would collide the moment a second device were revoked (DECISIONS.md A10).
func (s *OnboardingService) revokePSK(ctx context.Context, tx *gorm.DB, device models.Device, reason string) error {
	if device.PSKID == nil {
		return nil
	}
	if err := s.deps.Hostapd.RevokePSK(ctx, *device.PSKID); err != nil {
		return fmt.Errorf("revoke psk on the access point: %w", err)
	}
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

// translateNotFound maps a repository miss onto the caller's domain error, leaving anything else
// wrapped for the log.
func translateNotFound(err error, domain error) error {
	if errors.Is(err, repository.ErrNotFound) {
		return domain
	}
	return fmt.Errorf("load: %w", err)
}
