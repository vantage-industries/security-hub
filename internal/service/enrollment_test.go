package service_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"gorm.io/gorm"

	"security-hub/internal/models"
	"security-hub/internal/repository"
	"security-hub/internal/service"
	"security-hub/internal/system/mock"
)

// enrollFixture is the topology plus a WiFiSettings row, because the enrolment response pairs the
// passphrase with the SSID an installer has to join.
func enrollFixture(t *testing.T) (*gorm.DB, *service.DeviceService, *mock.HostapdManager) {
	t.Helper()

	db := newServiceDB(t)
	seedTopology(t, db)

	settings := models.WiFiSettings{
		ID: models.WiFiSettingsID, SSID: "VantageOS-Setup", SecurityMode: "wpa2_wpa3_mixed",
		PMFEnabled: true, MinPSKEntropy: 20, Channel: 6, Band: "dual",
	}
	if err := db.Create(&settings).Error; err != nil {
		t.Fatalf("seed wifi settings: %v", err)
	}

	hostapd := mock.NewHostapdManager(db)
	deps := newDeps(t, db)
	deps.Hostapd = hostapd

	return db, service.NewDeviceService(deps, startReconciler(t, deps)), hostapd
}

// TestEnrollLandsInQuarantineAwaitingADecision is the shape of the flow: a device the appliance
// has never seen gets a credential and a place in the queue, and nothing more. Enrolment must not
// be a back door around quarantine-first — an operator who could enrol straight into `trusted`
// would be skipping the fingerprinting the whole design is built on.
func TestEnrollLandsInQuarantineAwaitingADecision(t *testing.T) {
	db, svc, _ := enrollFixture(t)

	cred, err := svc.Enroll(context.Background(), service.EnrollRequest{
		DisplayName: "Bedroom lamp", Actor: testActor(),
	})
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}

	device, err := repository.GetDevice(db, cred.Device.ID)
	if err != nil {
		t.Fatalf("reload enrolled device: %v", err)
	}
	if device.VLANID != models.VLANQuarantine {
		t.Errorf("enrolled into VLAN %d, want quarantine (%d)", device.VLANID, models.VLANQuarantine)
	}
	if device.Classification != models.ClassQuarantine {
		t.Errorf("classification = %q, want quarantine", device.Classification)
	}
	if device.ClassifiedAt != nil {
		t.Error("ClassifiedAt is set on a device nobody has decided about; it would drop straight " +
			"out of the onboarding queue")
	}
	if device.OnboardingState != models.OnboardingPending {
		t.Errorf("onboarding state = %q, want pending", device.OnboardingState)
	}
	if device.LastSeen != nil {
		t.Error("LastSeen is set on a device that has never associated")
	}
	if !service.EnrolledButNeverConnected(device) {
		t.Error("a freshly enrolled device does not report as awaiting its first connection, so " +
			"the UI cannot tell it apart from one that has already arrived")
	}

	pending, _, err := repository.ListPendingOnboarding(db, 100, 0)
	if err != nil {
		t.Fatalf("list pending: %v", err)
	}
	var queued bool
	for _, d := range pending {
		queued = queued || d.ID == device.ID
	}
	if !queued {
		t.Error("the enrolled device is not in the onboarding queue, so no operator will ever see it")
	}
}

// TestEnrollDeclaresTheCredentialToTheAccessPoint is the point of the whole exercise. hostapd will
// not let a station associate unless its passphrase is already in wpa_psk_file, so an enrolment
// whose PSK never reaches the AP hands the installer a key that cannot work.
func TestEnrollDeclaresTheCredentialToTheAccessPoint(t *testing.T) {
	_, svc, hostapd := enrollFixture(t)

	cred, err := svc.Enroll(context.Background(), service.EnrollRequest{
		DisplayName: "Bedroom lamp", Actor: testActor(),
	})
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}

	if cred.Sync.Status != service.SyncApplied {
		t.Fatalf("credential sync = %q (%s), want applied — the response promised a key the "+
			"access point has not learned", cred.Sync.Status, cred.Sync.Error)
	}

	var found bool
	for _, a := range hostapd.Assignments() {
		if a.PSKID != cred.PSKID {
			continue
		}
		found = true
		if a.VLANID != models.VLANQuarantine {
			t.Errorf("the credential steers into VLAN %d, want quarantine (%d)",
				a.VLANID, models.VLANQuarantine)
		}
	}
	if !found {
		t.Errorf("PSK %q was never declared to hostapd; the device could not associate", cred.PSKID)
	}
}

// TestEnrollNeverPersistsTheSecret repeats the storage discipline for the new door. The rotation
// path is covered separately; this one exists because enrolment is now where most credentials are
// born, and the QR payload is a second copy of the same secret.
func TestEnrollNeverPersistsTheSecret(t *testing.T) {
	db, svc, _ := enrollFixture(t)

	cred, err := svc.Enroll(context.Background(), service.EnrollRequest{
		DisplayName: "Bedroom lamp", Actor: testActor(),
	})
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if cred.PSK == "" {
		t.Fatal("Enroll returned no passphrase")
	}

	assertSecretAbsentFromDatabase(t, db, cred.PSK)
	assertSecretAbsentFromDatabase(t, db, cred.QRPayload)

	if cred.PSKID == cred.PSK {
		t.Fatal("the credential identifier is the secret itself")
	}
	if _, err := repository.GetActiveDevicePSK(db, cred.Device.ID); err != nil {
		t.Errorf("no active PSK history row for the enrolled device: %v", err)
	}
}

// TestEnrollBuildsAScannableQRPayload: an installer points a phone at this, so the SSID must be
// the one the appliance broadcasts and the reserved characters must be escaped — an unescaped
// semicolon truncates the payload and the code scans into nonsense.
func TestEnrollBuildsAScannableQRPayload(t *testing.T) {
	_, svc, _ := enrollFixture(t)

	cred, err := svc.Enroll(context.Background(), service.EnrollRequest{
		DisplayName: "Bedroom lamp", Actor: testActor(),
	})
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}

	if cred.SSID != "VantageOS-Setup" {
		t.Errorf("SSID = %q, want the network the appliance actually broadcasts", cred.SSID)
	}
	want := "WIFI:T:WPA;S:VantageOS-Setup;P:" + cred.PSK + ";;"
	if cred.QRPayload != want {
		t.Errorf("QR payload = %q, want %q", cred.QRPayload, want)
	}

	escaped := service.WiFiQRPayload(`Guest;Net`, `p:a"s,s\word`)
	if escaped != `WIFI:T:WPA;S:Guest\;Net;P:p\:a\"s\,s\\word;;` {
		t.Errorf("reserved characters are not escaped: %s", escaped)
	}
}

// TestEnrollRecordsTheMACWithoutMakingItTheIdentity: a MAC is a convenience for resolving the
// vendor early. Enrolling the same hardware twice is refused, because two device rows sharing one
// address would collide on the unique index and split the device's history in half.
func TestEnrollRecordsTheMACWithoutMakingItTheIdentity(t *testing.T) {
	db, svc, _ := enrollFixture(t)
	ctx := context.Background()

	cred, err := svc.Enroll(ctx, service.EnrollRequest{
		DisplayName: "Hallway camera", MAC: "5C:E9:31:11:22:33", Actor: testActor(),
	})
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}

	device, err := repository.GetDevice(db, cred.Device.ID)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if len(device.MACs) != 1 || device.MACs[0].MAC != "5ce931112233" {
		t.Fatalf("MAC was not normalised to bare lowercase hex: %+v", device.MACs)
	}
	// The identity is still the credential: the PSK is what hostapd matches, and it exists
	// independently of the address.
	if device.PSKID == nil || *device.PSKID != cred.PSKID {
		t.Error("the enrolled device is not anchored to the credential that was issued")
	}

	_, err = svc.Enroll(ctx, service.EnrollRequest{
		DisplayName: "Hallway camera (again)", MAC: "5c-e9-31-11-22-33", Actor: testActor(),
	})
	if !errors.Is(err, service.ErrMACInUse) {
		t.Errorf("re-enrolling known hardware returned %v, want ErrMACInUse", err)
	}
}

// TestEnrollRejectsAGroupAddress: a multicast address can never be a station, and accepting one
// would create a device that no association could ever match.
func TestEnrollRejectsAGroupAddress(t *testing.T) {
	_, svc, _ := enrollFixture(t)

	_, err := svc.Enroll(context.Background(), service.EnrollRequest{
		DisplayName: "Nothing", MAC: "01:00:5e:00:00:01", Actor: testActor(),
	})
	if !errors.Is(err, service.ErrMACNotUnicast) {
		t.Errorf("enrolling a multicast address returned %v, want ErrMACNotUnicast", err)
	}
}

// TestEnrollIsAudited: enrolment mints a credential for the network, which is exactly the class of
// action the audit trail exists for — and the entry must carry the identifier, never the secret.
func TestEnrollIsAudited(t *testing.T) {
	db, svc, _ := enrollFixture(t)

	cred, err := svc.Enroll(context.Background(), service.EnrollRequest{
		DisplayName: "Bedroom lamp", MAC: "5c:e9:31:44:55:66", Actor: testActor(),
	})
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}

	var entries []models.AuditLog
	if err := db.Where("action = ?", "device.enroll").Find(&entries).Error; err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("found %d device.enroll audit entries, want 1", len(entries))
	}
	entry := entries[0]
	if entry.ResourceID != cred.Device.ID || entry.Result != models.AuditSuccess {
		t.Errorf("audit entry does not describe the enrolment: %+v", entry)
	}
	if !strings.Contains(entry.Details, cred.PSKID) {
		t.Error("the audit entry does not record which credential was issued")
	}
	if strings.Contains(entry.Details, cred.PSK) {
		t.Fatal("the audit entry contains the passphrase")
	}
}

// TestEnrolledDeviceCanBeApproved closes the loop: the queue entry an enrolment creates is a real
// one that the existing reclassification transaction accepts, rather than a row shaped just
// differently enough to be rejected.
func TestEnrolledDeviceCanBeApproved(t *testing.T) {
	db := newServiceDB(t)
	seedTopology(t, db)
	if err := db.Create(&models.WiFiSettings{
		ID: models.WiFiSettingsID, SSID: "VantageOS-Setup",
	}).Error; err != nil {
		t.Fatalf("seed wifi settings: %v", err)
	}

	deps := newDeps(t, db)
	rec := startReconciler(t, deps)
	devices := service.NewDeviceService(deps, rec)
	onboarding := service.NewOnboardingService(deps, service.NewClassificationService(deps, rec))
	ctx := context.Background()

	cred, err := devices.Enroll(ctx, service.EnrollRequest{
		DisplayName: "Bedroom lamp", Actor: testActor(),
	})
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}

	if _, err := onboarding.Approve(ctx, service.ApproveRequest{
		DeviceID: cred.Device.ID, TargetVLANID: models.VLANIoT,
		DisplayName: "Bedroom lamp", Actor: testActor(),
	}); err != nil {
		t.Fatalf("Approve an enrolled device: %v", err)
	}

	device, err := repository.GetDevice(db, cred.Device.ID)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if device.VLANID != models.VLANIoT || device.OnboardingState != models.OnboardingApproved {
		t.Errorf("after approval: vlan %d state %q, want vlan %d approved",
			device.VLANID, device.OnboardingState, models.VLANIoT)
	}
}

// TestEnrollIssuesATypableKey is the acceptance condition for the whole change: what comes back
// has to be something a person will type into a camera's setup app on a phone keyboard.
func TestEnrollIssuesATypableKey(t *testing.T) {
	_, svc, _ := enrollFixture(t)

	cred, err := svc.Enroll(context.Background(), service.EnrollRequest{
		DisplayName: "Bedroom lamp", Actor: testActor(),
	})
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}

	if len(cred.PSK) > 12 {
		t.Errorf("issued a %d-character key (%q); nobody types that into a camera",
			len(cred.PSK), cred.PSK)
	}
	if cred.PSK != strings.ToLower(cred.PSK) {
		t.Errorf("issued %q with mixed case", cred.PSK)
	}
	if cred.OperatorSupplied {
		t.Error("a generated key is reported as operator-supplied")
	}
}

// TestEnrollHonoursTheConfiguredLength: the length lives in WiFiSettings so an operator can trade
// typing effort against entropy without a rebuild.
func TestEnrollHonoursTheConfiguredLength(t *testing.T) {
	db, svc, _ := enrollFixture(t)

	if err := db.Model(&models.WiFiSettings{ID: models.WiFiSettingsID}).
		Update("DevicePSKLength", 8).Error; err != nil {
		t.Fatalf("shorten the configured length: %v", err)
	}

	cred, err := svc.Enroll(context.Background(), service.EnrollRequest{
		DisplayName: "Bedroom lamp", Actor: testActor(),
	})
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if len(cred.PSK) != 8 {
		t.Errorf("key length = %d, want the configured 8", len(cred.PSK))
	}
}

// TestEnrollAcceptsAnOperatorChosenKey. Some vendor apps refuse anything but the key already
// configured on the device, and some installers want one they can dictate over the phone.
func TestEnrollAcceptsAnOperatorChosenKey(t *testing.T) {
	db, svc, _ := enrollFixture(t)

	cred, err := svc.Enroll(context.Background(), service.EnrollRequest{
		DisplayName: "Hallway camera", PSK: "kitchen-cam-7", Actor: testActor(),
	})
	if err != nil {
		t.Fatalf("Enroll with a chosen key: %v", err)
	}
	if cred.PSK != "kitchen-cam-7" {
		t.Errorf("issued %q, want the operator's own key", cred.PSK)
	}
	if !cred.OperatorSupplied {
		t.Error("an operator-chosen key is not reported as such, so the UI cannot adjust its warning")
	}
	if !strings.Contains(cred.QRPayload, "kitchen-cam-7") {
		t.Errorf("the QR payload does not carry the issued key: %q", cred.QRPayload)
	}

	// It is still a credential: it must not be written down anywhere, chosen or generated.
	assertSecretAbsentFromDatabase(t, db, "kitchen-cam-7")
}

// A chosen key still has to be one WPA can carry and one an attacker does not guess first.
func TestEnrollRejectsAnUnusableChosenKey(t *testing.T) {
	_, svc, _ := enrollFixture(t)
	ctx := context.Background()

	for _, tc := range []struct {
		name string
		psk  string
		want error
	}{
		{"below the WPA floor", "cam1", service.ErrPassphraseLength},
		{"the first guess", "password123", service.ErrPassphraseCommon},
		{"unreproducible whitespace", "hallwaycam ", service.ErrPassphraseSurrounded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := svc.Enroll(ctx, service.EnrollRequest{
				DisplayName: "Nope", PSK: tc.psk, Actor: testActor(),
			})
			if !errors.Is(err, tc.want) {
				t.Errorf("Enroll with %q = %v, want %v", tc.psk, err, tc.want)
			}
		})
	}
}

// The audit trail records who chose the key, never the key. That distinction is the whole point:
// "the installer picked this one" is security-relevant, the string itself must not be recoverable.
func TestEnrollAuditsWhoChoseTheKey(t *testing.T) {
	db, svc, _ := enrollFixture(t)

	cred, err := svc.Enroll(context.Background(), service.EnrollRequest{
		DisplayName: "Hallway camera", PSK: "kitchen-cam-7", Actor: testActor(),
	})
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}

	var entry models.AuditLog
	if err := db.Where("action = ?", "device.enroll").First(&entry).Error; err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if !strings.Contains(entry.Details, `"operator_supplied":true`) {
		t.Errorf("the audit entry does not record that the operator chose the key: %s", entry.Details)
	}
	if strings.Contains(entry.Details, cred.PSK) {
		t.Fatal("the audit entry contains the passphrase")
	}
}
