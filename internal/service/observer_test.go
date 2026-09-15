package service_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"gorm.io/gorm"

	"security-hub/internal/models"
	"security-hub/internal/repository"
	"security-hub/internal/service"
	"security-hub/internal/system"
)

// The observer is what makes an enrolled device's arrival visible. These tests drive it against
// scripted hostapd and dnsmasq views, because the interesting cases are all disagreements between
// what the radio reports and what the database believes — and on real hardware those are the ones
// that arrive at 3am.

// fakeStations is a HostapdManager whose association table a test controls. GeneratePSK is real:
// the secret has to be a secret even here.
type fakeStations struct {
	system.HostapdManager
	stations []system.Station
	err      error
}

func (f *fakeStations) ConnectedStations(context.Context) ([]system.Station, error) {
	return f.stations, f.err
}

// fakeLeases is a DHCPManager whose lease table a test controls.
type fakeLeases struct {
	system.DHCPManager
	leases []system.Lease
	err    error
}

func (f *fakeLeases) ActiveLeases(context.Context) ([]system.Lease, error) {
	return f.leases, f.err
}

func observerFixture(t *testing.T) (*gorm.DB, *service.DeviceObserver, *fakeStations, *fakeLeases, models.Device) {
	t.Helper()

	db := newServiceDB(t)
	device := seedTopology(t, db)

	deps := newDeps(t, db)
	stations := &fakeStations{HostapdManager: deps.Hostapd}
	leases := &fakeLeases{DHCPManager: deps.DHCP}
	deps.Hostapd, deps.DHCP = stations, leases

	return db, service.NewDeviceObserver(deps, service.ObserverConfig{}), stations, leases, device
}

func observe(t *testing.T, obs *service.DeviceObserver) service.Observation {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	result, err := obs.ObserveOnce(ctx)
	if err != nil {
		t.Fatalf("ObserveOnce: %v", err)
	}
	return result
}

// TestObserverRecordsAnArrival is the flow's missing half: a device that has been enrolled and has
// now typed its passphrase in. Everything the API knows about that event — the MAC, the session,
// the address, `last_seen` — comes from this pass, and until it runs the device looks like it never
// showed up.
func TestObserverRecordsAnArrival(t *testing.T) {
	db, obs, stations, leases, device := observerFixture(t)
	now := time.Now().UTC()

	stations.stations = []system.Station{{
		MAC: "aabbcc112233", PSKID: *device.PSKID, VLANID: models.VLANQuarantine,
		ConnectedAt: now.Add(-2 * time.Minute), LastActivity: now.Add(-time.Second),
		IsAuthorized: true,
	}}
	leases.leases = []system.Lease{{
		MAC: "aabbcc112233", IPAddress: "192.168.5.42", VLANID: models.VLANQuarantine,
		Starts: now.Add(-2 * time.Minute), Ends: now.Add(12 * time.Hour),
	}}

	result := observe(t, obs)
	if result.MACsLearned != 1 || result.SessionsOpened != 1 || result.LeasesRecorded != 1 {
		t.Fatalf("first pass recorded %+v; want one MAC, one session and one lease", result)
	}

	reloaded, err := repository.GetDevice(db, device.ID)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if reloaded.LastSeen == nil {
		t.Error("LastSeen is still null after the device associated, so the operator cannot tell " +
			"whether anyone ever typed the passphrase")
	}
	var learned bool
	for _, mac := range reloaded.MACs {
		learned = learned || mac.MAC == "aabbcc112233"
	}
	if !learned {
		t.Error("the associated MAC was not attributed to the device")
	}

	lease, err := repository.GetCurrentDeviceLease(db, device.ID)
	if err != nil {
		t.Fatalf("no current lease after observation: %v", err)
	}
	if lease.IPAddress != "192.168.5.42" {
		t.Errorf("current lease = %s, want the address dnsmasq actually handed out (192.168.5.42); "+
			"every device-scoped rule is rendered against this", lease.IPAddress)
	}
}

// TestObserverIsIdempotent: the loop runs every 15 seconds forever. A pass that re-recorded a
// standing association would grow a session row per tick and make the history unreadable within
// a day.
func TestObserverIsIdempotent(t *testing.T) {
	db, obs, stations, leases, device := observerFixture(t)
	now := time.Now().UTC()

	stations.stations = []system.Station{{
		MAC: "aabbcc112233", PSKID: *device.PSKID, VLANID: models.VLANQuarantine,
		ConnectedAt: now.Add(-time.Hour),
	}}
	leases.leases = []system.Lease{{
		MAC: "aabbcc112233", IPAddress: "192.168.5.42", VLANID: models.VLANQuarantine,
		Starts: now.Add(-time.Hour), Ends: now.Add(11 * time.Hour),
	}}

	observe(t, obs)
	second := observe(t, obs)

	if second.Changed() {
		t.Errorf("a second pass over an unchanged appliance recorded %+v; it must record nothing", second)
	}

	sessions, total, err := repository.ListDeviceSessions(db, device.ID, 100, 0)
	if err != nil {
		t.Fatalf("list sessions: %v", err)
	}
	if total != 1 {
		t.Errorf("%d session rows after two passes over one association, want 1", total)
	}
	if len(sessions) == 1 && sessions[0].DisconnectedAt != nil {
		t.Error("the session of a still-associated device was closed")
	}

	var leaseCount int64
	if err := db.Model(&models.IPLease{}).Where("device_id = ?", device.ID).
		Count(&leaseCount).Error; err != nil {
		t.Fatalf("count leases: %v", err)
	}
	// One from the seeded topology, one observed. A renewal must refresh, not accumulate.
	if leaseCount != 2 {
		t.Errorf("%d lease rows after two passes, want 2 (the seeded one plus the observed one)",
			leaseCount)
	}
}

// TestObserverClosesAVanishedSession: a device that unplugs sends nothing. The only evidence is
// its absence from the next association table, and without acting on it every device stays
// "connected" forever.
func TestObserverClosesAVanishedSession(t *testing.T) {
	db, obs, stations, _, device := observerFixture(t)

	stations.stations = []system.Station{{
		MAC: "aabbcc112233", PSKID: *device.PSKID, VLANID: models.VLANQuarantine,
		ConnectedAt: time.Now().UTC().Add(-time.Hour),
	}}
	observe(t, obs)

	stations.stations = nil
	if result := observe(t, obs); result.SessionsClosed != 1 {
		t.Fatalf("a departed station closed %d sessions, want 1", result.SessionsClosed)
	}

	sessions, _, err := repository.ListDeviceSessions(db, device.ID, 100, 0)
	if err != nil {
		t.Fatalf("list sessions: %v", err)
	}
	if len(sessions) != 1 || sessions[0].DisconnectedAt == nil {
		t.Error("the session was not closed when the station disappeared")
	}
}

// TestObserverDoesNotDisconnectEveryoneWhenHostapdIsUnreachable pins the failure that would hurt
// most. This appliance currently has no hostapd control socket at all, so the station read fails on
// every pass — and an absent answer must never be read as "nobody is connected".
func TestObserverDoesNotDisconnectEveryoneWhenHostapdIsUnreachable(t *testing.T) {
	db, obs, stations, leases, device := observerFixture(t)
	now := time.Now().UTC()

	stations.stations = []system.Station{{
		MAC: "aabbcc112233", PSKID: *device.PSKID, VLANID: models.VLANQuarantine,
		ConnectedAt: now.Add(-time.Hour),
	}}
	observe(t, obs)

	// hostapd_cli goes away; dnsmasq keeps working, and its lease must still be recorded.
	stations.stations, stations.err = nil, errors.New("no control socket")
	leases.leases = []system.Lease{{
		MAC: "aabbcc112233", IPAddress: "192.168.5.42", VLANID: models.VLANQuarantine,
		Starts: now, Ends: now.Add(12 * time.Hour),
	}}

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	result, err := obs.ObserveOnce(ctx)
	if err == nil {
		t.Fatal("a failed station read was reported as a clean pass")
	}
	if result.SessionsClosed != 0 {
		t.Errorf("%d sessions were closed on the strength of a failed read; every device on the "+
			"appliance would show as disconnected", result.SessionsClosed)
	}
	if result.LeasesRecorded != 1 {
		t.Errorf("the lease read succeeded but recorded %d leases; one source failing must not "+
			"discard the other", result.LeasesRecorded)
	}

	sessions, _, err := repository.ListDeviceSessions(db, device.ID, 100, 0)
	if err != nil {
		t.Fatalf("list sessions: %v", err)
	}
	if len(sessions) != 1 || sessions[0].DisconnectedAt != nil {
		t.Error("the session was closed although hostapd simply could not be asked")
	}
}

// TestObserverIgnoresAnUnknownCredential: a PSK revoked while its station was still associated
// keeps that association until the AP drops it. The observer must count it and move on rather than
// inventing a device row for a credential nobody holds.
func TestObserverIgnoresAnUnknownCredential(t *testing.T) {
	db, obs, stations, _, _ := observerFixture(t)

	stations.stations = []system.Station{{
		MAC: "ddeeff445566", PSKID: "psk-that-no-device-holds", VLANID: models.VLANQuarantine,
	}}

	result := observe(t, obs)
	if result.UnknownStations != 1 {
		t.Errorf("unknown stations = %d, want 1", result.UnknownStations)
	}
	if result.MACsLearned != 0 || result.SessionsOpened != 0 {
		t.Errorf("a station with no credential owner produced %+v; it must produce nothing", result)
	}

	var devices int64
	if err := db.Model(&models.Device{}).Count(&devices).Error; err != nil {
		t.Fatalf("count devices: %v", err)
	}
	if devices != 1 {
		t.Errorf("%d devices exist, want the 1 that was seeded — the observer invented one", devices)
	}
}

// TestObserverRecordsTheHeldAddressNotTheReservation pins the defect that made setting a static IP
// look like it dropped the device off the network. A reservation is intent; dnsmasq hands the
// address over at the next lease, so until then the device is still on its old one. The lease row
// is what every device-scoped rule is rendered against, so recording the reservation there put the
// device behind rules matching an address nobody held, and only a reconnect fixed it.
func TestObserverRecordsTheHeldAddressNotTheReservation(t *testing.T) {
	db, obs, _, leases, device := observerFixture(t)

	if err := repository.SetReservedIP(db, device.ID, "192.168.5.7", true); err != nil {
		t.Fatalf("reserve ip: %v", err)
	}
	// The device is still on the address it took before the reservation reached dnsmasq.
	leases.leases = []system.Lease{{
		MAC: "5ce931aabbcc", IPAddress: "192.168.5.100", VLANID: models.VLANQuarantine,
		Starts: time.Now().UTC(), Ends: time.Now().UTC().Add(6 * time.Hour),
	}}

	// Nothing to record: the device is on the address the fixture already knows about, so the pass
	// refreshes it. What matters is which address survives as current.
	if result := observe(t, obs); result.LeasesRecorded != 0 {
		t.Errorf("the observer recorded %d leases for an address it already knew",
			result.LeasesRecorded)
	}

	lease, err := repository.GetCurrentDeviceLease(db, device.ID)
	if err != nil {
		t.Fatalf("current lease: %v", err)
	}
	if lease.IPAddress != "192.168.5.100" {
		t.Errorf("current lease is %s, want the held 192.168.5.100", lease.IPAddress)
	}
	if lease.IsStatic {
		t.Error("lease marked static while the device holds an address other than its reservation")
	}

	// The reservation survives untouched: the observer records fact and never edits intent.
	fresh, err := repository.GetDevice(db, device.ID)
	if err != nil {
		t.Fatalf("reload device: %v", err)
	}
	if fresh.ReservedIP == nil || *fresh.ReservedIP != "192.168.5.7" {
		t.Errorf("reservation = %v, want it left at 192.168.5.7", fresh.ReservedIP)
	}
}

// Once the device takes up the reserved address, the lease it holds is the reservation — and that
// is the only thing is_static is allowed to mean.
func TestObserverMarksTheLeaseStaticOnceTheReservationIsTakenUp(t *testing.T) {
	db, obs, _, leases, device := observerFixture(t)

	if err := repository.SetReservedIP(db, device.ID, "192.168.5.7", true); err != nil {
		t.Fatalf("reserve ip: %v", err)
	}
	leases.leases = []system.Lease{{
		MAC: "5ce931aabbcc", IPAddress: "192.168.5.7", VLANID: models.VLANQuarantine,
		Starts: time.Now().UTC(), Ends: time.Now().UTC().Add(6 * time.Hour),
	}}
	observe(t, obs)

	lease, err := repository.GetCurrentDeviceLease(db, device.ID)
	if err != nil {
		t.Fatalf("current lease: %v", err)
	}
	if lease.IPAddress != "192.168.5.7" || !lease.IsStatic {
		t.Errorf("lease is %s (static=%v), want 192.168.5.7 static", lease.IPAddress, lease.IsStatic)
	}
}

// TestObserverMovesAMACToTheDeviceHoldingTheCredential: identity is anchored to the PSK. The same
// hardware re-enrolled is a new device row holding an address the old one knows, and DeviceMAC.MAC
// is globally unique — so the address has to follow the credential in use, not collide with it.
func TestObserverMovesAMACToTheDeviceHoldingTheCredential(t *testing.T) {
	db, obs, stations, _, old := observerFixture(t)

	pskID := "psk-replacement"
	replacement := models.Device{
		PSKID: &pskID, DisplayName: "Re-enrolled lamp",
		VLANID: models.VLANQuarantine, Classification: models.ClassQuarantine,
		ClassifiedBy: models.ByUser, OnboardingState: models.OnboardingPending,
		FirstSeen: time.Now().UTC(), IsActive: true,
	}
	if err := db.Create(&replacement).Error; err != nil {
		t.Fatalf("create replacement device: %v", err)
	}

	// The seeded MAC belongs to the old device row; the station presenting it holds the new PSK.
	stations.stations = []system.Station{{
		MAC: "5ce931aabbcc", PSKID: pskID, VLANID: models.VLANQuarantine,
		ConnectedAt: time.Now().UTC(),
	}}
	observe(t, obs)

	row, err := repository.FindDeviceMAC(db, "5ce931aabbcc")
	if err != nil {
		t.Fatalf("find mac: %v", err)
	}
	if row.DeviceID != replacement.ID {
		t.Errorf("MAC still belongs to device %s, want the one holding the credential (%s)",
			row.DeviceID, replacement.ID)
	}
	if row.DeviceID == old.ID {
		t.Error("the address stayed with the retired identity, so the new device has no MAC at all")
	}
}

func TestObserverFillsTheVendorOfAMACLearnedBeforeTheOUIImport(t *testing.T) {
	db, obs, stations, _, device := observerFixture(t)

	stations.stations = []system.Station{{
		MAC: "6827370db0ac", PSKID: *device.PSKID, VLANID: models.VLANQuarantine,
		ConnectedAt: time.Now().UTC(),
	}}
	observe(t, obs)

	if err := db.Create(&models.OUIVendor{
		Prefix: "682737", PrefixLen: 24, Vendor: "Samsung Electronics", Registry: models.RegistryMAL,
	}).Error; err != nil {
		t.Fatalf("import oui: %v", err)
	}
	observe(t, obs)

	row, err := repository.FindDeviceMAC(db, "6827370db0ac")
	if err != nil {
		t.Fatalf("find mac: %v", err)
	}
	if row.OUIVendor != "Samsung Electronics" {
		t.Errorf("mac vendor = %q, want Samsung Electronics", row.OUIVendor)
	}
	reloaded, err := repository.GetDevice(db, device.ID)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if reloaded.VendorName == "" {
		t.Error("device vendor still empty after the import")
	}
}

// TestObserverIgnoresALeaseFromAnAbandonedSegment pins the reclassification interaction. dnsmasq
// keeps a lease until it expires, so a device that has just been moved leaves one behind in its old
// segment — but hostapd has already put its station on the new bridge, so it is not reachable at
// that address. Recording it would give the device an unreachable IP and render every device-scoped
// rule, timed internet windows included, against it.
func TestObserverIgnoresALeaseFromAnAbandonedSegment(t *testing.T) {
	db, obs, _, leases, device := observerFixture(t)

	// The device now lives in IoT; its quarantine lease is what dnsmasq still remembers.
	if err := repository.SetClassification(db, device.ID, models.VLANIoT, models.ClassIoT,
		models.ByUser, time.Now().UTC()); err != nil {
		t.Fatalf("reclassify: %v", err)
	}
	if err := repository.CloseCurrentLease(db, device.ID); err != nil {
		t.Fatalf("close lease: %v", err)
	}
	fresh := models.IPLease{
		DeviceID: device.ID, MAC: "5ce931aabbcc", IPAddress: "192.168.50.100",
		VLANID: models.VLANIoT, IsCurrent: true, LeaseStart: time.Now().UTC(),
	}
	if err := repository.CreateLease(db, &fresh); err != nil {
		t.Fatalf("create lease: %v", err)
	}

	leases.leases = []system.Lease{{
		MAC: "5ce931aabbcc", IPAddress: "192.168.5.100", VLANID: models.VLANQuarantine,
		Starts: time.Now().UTC().Add(-time.Hour), Ends: time.Now().UTC().Add(11 * time.Hour),
	}}

	if result := observe(t, obs); result.LeasesRecorded != 0 {
		t.Errorf("recorded %d leases from an abandoned segment, want 0", result.LeasesRecorded)
	}

	current, err := repository.GetCurrentDeviceLease(db, device.ID)
	if err != nil {
		t.Fatalf("current lease: %v", err)
	}
	if current.IPAddress != "192.168.50.100" || current.VLANID != models.VLANIoT {
		t.Errorf("current lease is %s in VLAN %d; the device was dragged back to an address it "+
			"cannot be reached at", current.IPAddress, current.VLANID)
	}
}

// TestDeviceListSeparatesEnabledFromConnected pins the distinction the list has to make. IsActive
// is administrative and nothing on the network maintains it; connectivity is observed and changes
// every time a device sleeps. Conflating them would report every sleeping camera as disabled.
func TestDeviceListSeparatesEnabledFromConnected(t *testing.T) {
	db, obs, stations, _, device := observerFixture(t)

	connected := func(want bool) []models.Device {
		t.Helper()
		devices, _, err := repository.ListDevices(db,
			repository.DeviceFilter{Connected: &want}, 100, 0)
		if err != nil {
			t.Fatalf("list devices: %v", err)
		}
		return devices
	}

	// Seeded but never observed: enabled, not connected.
	if got := connected(true); len(got) != 0 {
		t.Fatalf("%d devices report as connected before any observation", len(got))
	}
	if got := connected(false); len(got) != 1 {
		t.Fatalf("%d devices report as disconnected, want the 1 seeded", len(got))
	}

	stations.stations = []system.Station{{
		MAC: "aabbcc112233", PSKID: *device.PSKID, VLANID: models.VLANQuarantine,
		ConnectedAt: time.Now().UTC().Add(-time.Minute),
	}}
	observe(t, obs)

	if got := connected(true); len(got) != 1 || got[0].ID != device.ID {
		t.Errorf("after associating, connected=true returned %d devices", len(got))
	}
	if got := connected(false); len(got) != 0 {
		t.Errorf("an associated device still reports as disconnected")
	}

	// It goes away; it is still enabled, and it is still in the historical view.
	stations.stations = nil
	observe(t, obs)

	if got := connected(true); len(got) != 0 {
		t.Errorf("a departed device still reports as connected")
	}
	reloaded, err := repository.GetDevice(db, device.ID)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if !reloaded.IsActive {
		t.Error("disconnecting flipped the administrative flag; a sleeping camera is not a disabled one")
	}
	if reloaded.LastSeen == nil {
		t.Error("a device that has been on the network has no last_seen, so no historical view finds it")
	}
}

// The historical question — "what has been on this network since X" — is answered by LastSeen,
// which only the observer moves. A device that has never associated must not appear.
func TestDeviceListFiltersByLastSeen(t *testing.T) {
	db, obs, stations, _, device := observerFixture(t)

	seenSince := func(since time.Time) []models.Device {
		t.Helper()
		devices, _, err := repository.ListDevices(db,
			repository.DeviceFilter{SeenSince: &since}, 100, 0)
		if err != nil {
			t.Fatalf("list devices: %v", err)
		}
		return devices
	}

	if got := seenSince(time.Now().UTC().Add(-24 * time.Hour)); len(got) != 0 {
		t.Fatalf("a device that never associated matched seen_since (%d devices)", len(got))
	}

	stations.stations = []system.Station{{
		MAC: "aabbcc112233", PSKID: *device.PSKID, VLANID: models.VLANQuarantine,
		ConnectedAt: time.Now().UTC(), LastActivity: time.Now().UTC(),
	}}
	observe(t, obs)

	if got := seenSince(time.Now().UTC().Add(-24 * time.Hour)); len(got) != 1 {
		t.Errorf("a device seen just now is missing from the last 24 hours (%d devices)", len(got))
	}
	if got := seenSince(time.Now().UTC().Add(time.Hour)); len(got) != 0 {
		t.Errorf("a device matched a window that has not started yet (%d devices)", len(got))
	}
}
