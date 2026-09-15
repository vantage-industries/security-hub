package service_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"security-hub/internal/models"
	"security-hub/internal/repository"
	"security-hub/internal/service"
	"security-hub/internal/system/mock"
)

func TestBlockingADomainReachesTheResolverForEveryDevice(t *testing.T) {
	db := newServiceDB(t)
	device := seedTopology(t, db)
	deps := newDeps(t, db)
	dhcp := deps.DHCP.(*mock.DHCPManager)
	svc := service.NewDNSService(deps, startReconciler(t, deps))

	pskID := "psk-second"
	other := models.Device{
		PSKID: &pskID, DisplayName: "Laptop",
		VLANID: models.VLANQuarantine, Classification: models.ClassQuarantine,
		ClassifiedBy: models.ByUser, OnboardingState: models.OnboardingPending,
		FirstSeen: time.Now().UTC(), IsActive: true,
	}
	if err := db.Create(&other).Error; err != nil {
		t.Fatalf("create device: %v", err)
	}
	now := time.Now().UTC()
	for _, id := range []string{device.ID, other.ID} {
		if err := repository.RecordDomainQuery(db, id, "www.wp.pl", now); err != nil {
			t.Fatalf("record query: %v", err)
		}
	}
	var row models.DNSDomain
	if err := db.Where("device_id = ? AND domain = ?", device.ID, "www.wp.pl").First(&row).Error; err != nil {
		t.Fatalf("load domain: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	if err := svc.Block(ctx, row.ID, testActor()); err != nil {
		t.Fatalf("block: %v", err)
	}

	waitForBlocklist(t, dhcp, []string{"www.wp.pl"})

	var blocked int64
	db.Model(&models.DNSDomain{}).Where("domain = ? AND is_blocked = ?", "www.wp.pl", true).Count(&blocked)
	if blocked != 2 {
		t.Errorf("%d rows marked blocked, want both devices' rows", blocked)
	}

	newPSK := "psk-third"
	newcomer := other
	newcomer.ID, newcomer.PSKID, newcomer.DisplayName = "", &newPSK, "Tablet"
	if err := db.Create(&newcomer).Error; err != nil {
		t.Fatalf("create newcomer: %v", err)
	}
	if err := repository.RecordDomainQuery(db, newcomer.ID, "www.wp.pl", now); err != nil {
		t.Fatalf("record newcomer query: %v", err)
	}
	var inherited models.DNSDomain
	if err := db.Where("device_id = ?", newcomer.ID).First(&inherited).Error; err != nil {
		t.Fatalf("load newcomer domain: %v", err)
	}
	if !inherited.IsBlocked {
		t.Error("a device first seen querying a blocked domain shows it as unblocked")
	}

	if err := svc.Unblock(ctx, row.ID, testActor()); err != nil {
		t.Fatalf("unblock: %v", err)
	}
	waitForBlocklist(t, dhcp, []string{})
}

func waitForBlocklist(t *testing.T, dhcp *mock.DHCPManager, want []string) {
	t.Helper()
	deadline := time.Now().Add(testTimeout)
	for time.Now().Before(deadline) {
		if got := dhcp.BlockedDomains(); slices.Equal(got, want) || (len(got) == 0 && len(want) == 0) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("blocklist = %v, want %v", dhcp.BlockedDomains(), want)
}
