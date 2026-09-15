package service_test

import (
	"context"
	"errors"
	"testing"

	"gorm.io/gorm"

	"security-hub/internal/models"
	"security-hub/internal/service"
	"security-hub/internal/system"
)

func wifiFixture(t *testing.T) (*service.NetworkService, *gorm.DB) {
	t.Helper()

	db := newServiceDB(t)
	seedTopology(t, db)
	if err := db.Create(&models.WiFiSettings{
		ID: models.WiFiSettingsID, SSID: "VantageOS", SecurityMode: "wpa2_wpa3_mixed",
		PMFEnabled: true, MinPSKEntropy: 20, DevicePSKLength: 12, Channel: 6, Band: "2_4",
	}).Error; err != nil {
		t.Fatalf("seed wifi settings: %v", err)
	}

	deps := newDeps(t, db)
	return service.NewNetworkService(deps, startReconciler(t, deps)), db
}

// The reported defect: PATCH /wifi/settings answered 200 for every field, but nothing renders
// hostapd's config — it has no conf.d and belongs to the image — so the SSID, channel, band,
// security mode and PMF were written to the database while the radio kept advertising the old
// ones. Refusing them is the honest answer; recording them was not.
func TestUpdateWiFiRefusesSettingsTheApplianceDoesNotWrite(t *testing.T) {
	svc, db := wifiFixture(t)
	ctx := context.Background()

	mode, band, on, channel := "wpa3", "5", true, 36
	for name, req := range map[string]service.UpdateWiFiRequest{
		"security_mode": {SecurityMode: &mode},
		"pmf_enabled":   {PMFEnabled: &on},
		"pmf_required":  {PMFRequired: &on},
		"channel":       {Channel: &channel},
		"band":          {Band: &band},
	} {
		req.Actor = testActor()
		if _, err := svc.UpdateWiFi(ctx, req); !errors.Is(err, service.ErrRadioReadOnly) {
			t.Errorf("%s: got %v, want ErrRadioReadOnly", name, err)
		}
	}

	var stored models.WiFiSettings
	if err := db.First(&stored, models.WiFiSettingsID).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if stored.SecurityMode != "wpa2_wpa3_mixed" || stored.Channel != 6 || stored.Band != "2_4" {
		t.Errorf("a refused request still changed the record: %+v", stored)
	}
}

// The SSID stays writable because it has a consumer inside the API: enrolment returns it, and its
// QR payload carries it, so an installer is told to join whatever this field says.
func TestUpdateWiFiAcceptsWhatTheAPIItselfReads(t *testing.T) {
	svc, _ := wifiFixture(t)

	ssid, length := "SecurityHub-Lab", 16
	updated, err := svc.UpdateWiFi(context.Background(), service.UpdateWiFiRequest{
		SSID: &ssid, DevicePSKLength: &length, Actor: testActor(),
	})
	if err != nil {
		t.Fatalf("UpdateWiFi: %v", err)
	}
	if updated.SSID != ssid || updated.DevicePSKLength != length {
		t.Errorf("got %q/%d, want %q/%d", updated.SSID, updated.DevicePSKLength, ssid, length)
	}
}

// A record that disagrees with the radio is the failure worth catching: enrolment hands the
// installer an SSID that is not on the air, and nothing else on the appliance compares the two.
func TestRadioDivergenceNamesTheStaleFields(t *testing.T) {
	recorded := models.WiFiSettings{
		SSID: "SecurityHub-Lab", SecurityMode: "wpa3", PMFEnabled: true, Channel: 36, Band: "5",
	}
	actual := system.RadioSettings{
		Readable: true, SSID: "VantageOS", SecurityMode: "wpa2_wpa3_mixed",
		PMFEnabled: true, Channel: 6, Band: "2_4",
	}

	got := service.RadioDivergence(recorded, actual)
	want := map[string]bool{"ssid": true, "security_mode": true, "channel": true, "band": true}
	if len(got) != len(want) {
		t.Fatalf("divergent = %v, want %v", got, want)
	}
	for _, f := range got {
		if !want[f] {
			t.Errorf("%q reported as divergent when it agrees", f)
		}
	}
}

// A setting hostapd never declared is unknown, not divergent — reporting it would make every
// appliance with a terse config look permanently out of sync.
func TestRadioDivergenceTreatsAnUndeclaredSettingAsUnknown(t *testing.T) {
	recorded := models.WiFiSettings{
		SSID: "VantageOS", SecurityMode: "wpa3", Channel: 6, Band: "2_4",
	}
	actual := system.RadioSettings{Readable: true, SSID: "VantageOS"}

	if got := service.RadioDivergence(recorded, actual); len(got) != 0 {
		t.Errorf("divergent = %v for a config that declares only the ssid", got)
	}
}

type fixedRadio struct {
	system.HostapdManager
	radio system.RadioSettings
}

func (f *fixedRadio) RadioSettings(context.Context) (system.RadioSettings, error) {
	return f.radio, nil
}

// The appliance reported `diverging: ssid, security_mode` with no way to fix it: PATCH refuses
// those fields, so the record could only be corrected by editing the database. The image owns
// them, so the record adopts what the radio declares.
func TestAdoptRadioSettingsTakesTheImagesValues(t *testing.T) {
	db := newServiceDB(t)
	seedTopology(t, db)
	if err := db.Create(&models.WiFiSettings{
		ID: models.WiFiSettingsID, SSID: "Kowalski-Home", SecurityMode: "wpa2_wpa3_mixed",
		PMFEnabled: true, PMFRequired: false, MinPSKEntropy: 20, DevicePSKLength: 12,
		Channel: 6, Band: "dual",
	}).Error; err != nil {
		t.Fatalf("seed wifi settings: %v", err)
	}

	deps := newDeps(t, db)
	ap := &fixedRadio{HostapdManager: deps.Hostapd, radio: system.RadioSettings{
		Readable: true, ConfigPath: "/etc/hostapd/vantageos-hostapd.conf",
		SSID: "VantageOS", SecurityMode: "wpa2", PMFEnabled: true, PMFRequired: true,
		Channel: 11, Band: "2_4",
	}}

	if err := service.AdoptRadioSettings(context.Background(), db, ap); err != nil {
		t.Fatalf("AdoptRadioSettings: %v", err)
	}

	var got models.WiFiSettings
	if err := db.First(&got, models.WiFiSettingsID).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got.SecurityMode != "wpa2" || !got.PMFRequired || got.Channel != 11 {
		t.Errorf("read-only fields were not adopted: %+v", got)
	}
	// Band stays "dual": the record describes an appliance with two radios, and one config
	// declares only its own. RadioDivergence exempts it, so adoption must not touch it either.
	if got.Band != "dual" {
		t.Errorf("band = %q; a dual-radio record was overwritten with one radio's band", got.Band)
	}
	// SSID is operator-writable and is left alone; the legacy-name migration owns that case.
	if got.SSID != "Kowalski-Home" {
		t.Errorf("ssid = %q; adoption overwrote a name the operator chose", got.SSID)
	}
}

// An unreadable config must not blank the record: "we could not tell" and "the radio declares
// nothing" are different answers.
func TestAdoptRadioSettingsIgnoresAnUnreadableConfig(t *testing.T) {
	svc, db := wifiFixture(t)
	_ = svc

	deps := newDeps(t, db)
	ap := &fixedRadio{HostapdManager: deps.Hostapd, radio: system.RadioSettings{
		Unreadable: "no hostapd config was readable",
	}}

	if err := service.AdoptRadioSettings(context.Background(), db, ap); err != nil {
		t.Fatalf("AdoptRadioSettings: %v", err)
	}

	var got models.WiFiSettings
	if err := db.First(&got, models.WiFiSettingsID).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got.SecurityMode != "wpa2_wpa3_mixed" || got.Channel != 6 {
		t.Errorf("an unreadable config overwrote the record: %+v", got)
	}
}
