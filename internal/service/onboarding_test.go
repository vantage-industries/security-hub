package service_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"security-hub/internal/models"
	"security-hub/internal/repository"
	"security-hub/internal/service"
)

func onboardingFixture(t *testing.T) (*service.OnboardingService, *service.DeviceService, models.Device, func() []models.Device) {
	t.Helper()

	db := newServiceDB(t)
	device := seedTopology(t, db)
	deps := newDeps(t, db)

	rec := startReconciler(t, deps)
	classification := service.NewClassificationService(deps, rec)
	onboarding := service.NewOnboardingService(deps, classification)

	pending := func() []models.Device {
		devices, _, err := repository.ListPendingOnboarding(db, 100, 0)
		if err != nil {
			t.Fatalf("list pending: %v", err)
		}
		return devices
	}
	return onboarding, service.NewDeviceService(deps, rec), device, pending
}

// TestPendingQueueReflectsDecisions pins a recorded defect. Without OnboardingState a rejected
// device reappears in the queue forever, because nothing else distinguishes "refused" from
// "still waiting" — both sit in quarantine with no ClassifiedAt.
func TestPendingQueueReflectsDecisions(t *testing.T) {
	onboarding, _, device, pending := onboardingFixture(t)
	ctx := context.Background()

	if got := pending(); len(got) != 1 || got[0].ID != device.ID {
		t.Fatalf("a newly seen device is not queued for onboarding: %d entries", len(got))
	}

	if err := onboarding.Reject(ctx, device.ID, testActor()); err != nil {
		t.Fatalf("Reject: %v", err)
	}

	if got := pending(); len(got) != 0 {
		t.Errorf("a rejected device is still queued (%d entries); it would resurface on every "+
			"DHCP lease", len(got))
	}
}

// TestRejectRevokesThePSK: a refused device must lose its credential, or it simply reassociates.
func TestRejectRevokesThePSK(t *testing.T) {
	onboarding, devices, device, _ := onboardingFixture(t)
	ctx := context.Background()

	if _, err := devices.RotatePSK(ctx, service.RotatePSKRequest{DeviceID: device.ID, Actor: testActor()}); err != nil {
		t.Fatalf("rotate: %v", err)
	}

	if err := onboarding.Reject(ctx, device.ID, testActor()); err != nil {
		t.Fatalf("Reject: %v", err)
	}

	reloaded, err := devices.Get(ctx, device.ID)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if reloaded.PSKID != nil {
		t.Errorf("rejected device kept PSK %q and could reassociate", *reloaded.PSKID)
	}
	if reloaded.OnboardingState != models.OnboardingRejected {
		t.Errorf("OnboardingState = %q, want rejected", reloaded.OnboardingState)
	}
	// A rejected device stays in quarantine rather than being moved somewhere new.
	if reloaded.VLANID != models.VLANQuarantine {
		t.Errorf("rejected device was moved to VLAN %d; it should stay in quarantine", reloaded.VLANID)
	}
}

// TestApproveAdmitsAndNames covers the happy path, which delegates entirely to the classification
// service rather than reimplementing the move.
func TestApproveAdmitsAndNames(t *testing.T) {
	onboarding, devices, device, pending := onboardingFixture(t)
	ctx := context.Background()

	if _, err := onboarding.Approve(ctx, service.ApproveRequest{
		DeviceID: device.ID, TargetVLANID: models.VLANIoT,
		DisplayName: "Kitchen Plug", Actor: testActor(),
	}); err != nil {
		t.Fatalf("Approve: %v", err)
	}

	admitted, _ := devices.Get(ctx, device.ID)
	if admitted.VLANID != models.VLANIoT {
		t.Errorf("VLANID = %d, want %d", admitted.VLANID, models.VLANIoT)
	}
	if admitted.DisplayName != "Kitchen Plug" {
		t.Errorf("DisplayName = %q", admitted.DisplayName)
	}
	if admitted.OnboardingState != models.OnboardingApproved {
		t.Errorf("OnboardingState = %q, want approved", admitted.OnboardingState)
	}
	if len(pending()) != 0 {
		t.Error("an approved device is still queued for onboarding")
	}
}

// TestDecisionsAreNotReplayable stops a settled case being reopened by a repeated or mistargeted
// request.
func TestDecisionsAreNotReplayable(t *testing.T) {
	onboarding, _, device, _ := onboardingFixture(t)
	ctx := context.Background()

	if _, err := onboarding.Approve(ctx, service.ApproveRequest{
		DeviceID: device.ID, TargetVLANID: models.VLANIoT, Actor: testActor(),
	}); err != nil {
		t.Fatalf("first approve: %v", err)
	}

	if _, err := onboarding.Approve(ctx, service.ApproveRequest{
		DeviceID: device.ID, TargetVLANID: models.VLANTrusted, Actor: testActor(),
	}); !errors.Is(err, service.ErrNotPendingOnboarding) {
		t.Errorf("re-approving: got %v, want ErrNotPendingOnboarding", err)
	}

	if err := onboarding.Reject(ctx, device.ID, testActor()); !errors.Is(err, service.ErrNotPendingOnboarding) {
		t.Errorf("rejecting an approved device: got %v, want ErrNotPendingOnboarding", err)
	}
}

// TestIDSQuarantinedDeviceIsNotPendingOnboarding keeps the two lists disjoint.
// A device the IDS isolated sits in quarantine just like a brand-new one, but it is not awaiting a
// human admission decision — surfacing it in the onboarding queue would invite an operator to
// "approve" a device that was quarantined for cause. ClassifiedAt is what separates them.
func TestIDSQuarantinedDeviceIsNotPendingOnboarding(t *testing.T) {
	db := newServiceDB(t)
	device := seedTopology(t, db)
	deps := newDeps(t, db)

	classification := newClassifier(t, deps)
	onboarding := service.NewOnboardingService(deps, classification)
	alerts := service.NewAlertService(deps, classification)
	ctx := context.Background()

	// Admit it, then have the IDS pull it back into quarantine.
	if _, err := onboarding.Approve(ctx, service.ApproveRequest{
		DeviceID: device.ID, TargetVLANID: models.VLANIoT, Actor: testActor(),
	}); err != nil {
		t.Fatalf("approve: %v", err)
	}

	alert := models.Alert{
		Timestamp: nowForTest(), EventType: models.EventAlert, Severity: models.SeverityHigh,
		Signature: "ET MALWARE beacon", DeviceID: &device.ID,
	}
	if err := repository.CreateAlert(db, &alert); err != nil {
		t.Fatalf("create alert: %v", err)
	}

	if _, err := alerts.AutoQuarantine(ctx, device.ID, alert.ID, "ET MALWARE beacon"); err != nil {
		t.Fatalf("AutoQuarantine: %v", err)
	}

	// It is back in quarantine...
	quarantined, _, err := repository.ListQuarantine(db, 100, 0)
	if err != nil {
		t.Fatalf("list quarantine: %v", err)
	}
	if len(quarantined) != 1 {
		t.Fatalf("quarantine list = %d, want 1", len(quarantined))
	}

	// ...but must not be offered as a pending onboarding decision.
	pending, _, err := repository.ListPendingOnboarding(db, 100, 0)
	if err != nil {
		t.Fatalf("list pending: %v", err)
	}
	if len(pending) != 0 {
		t.Errorf("an IDS-quarantined device appeared in the onboarding queue (%d entries)", len(pending))
	}

	// The alert records that it caused the isolation, so the UI can explain the move.
	reloaded, err := repository.GetAlert(db, alert.ID)
	if err != nil {
		t.Fatalf("reload alert: %v", err)
	}
	if !reloaded.AutoQuarantined {
		t.Error("the triggering alert was not flagged as auto-quarantining")
	}
}

func nowForTest() time.Time { return time.Now().UTC() }
