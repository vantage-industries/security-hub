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

// fakeResolver is a ResolverLogReader whose view of dnsmasq's log a test controls.
type fakeResolver struct {
	obs system.ResolverObservations
	err error
}

func (f *fakeResolver) Observations(context.Context, time.Time, int) (system.ResolverObservations, error) {
	return f.obs, f.err
}

func resolverFixture(t *testing.T) (*gorm.DB, *service.DeviceObserver, *fakeResolver, models.Device) {
	t.Helper()

	db := newServiceDB(t)
	device := seedTopology(t, db)

	resolver := &fakeResolver{}
	deps := newDeps(t, db)
	deps.Resolver = resolver
	// Stations and leases are out of scope here; an empty view keeps the pass to the log.
	deps.Hostapd = &fakeStations{HostapdManager: deps.Hostapd}
	deps.DHCP = &fakeLeases{DHCPManager: deps.DHCP}

	return db, service.NewDeviceObserver(deps, service.ObserverConfig{}), resolver, device
}

// leaseFor gives the device a current lease, which is how a DNS query is attributed to it.
func leaseFor(t *testing.T, db *gorm.DB, deviceID, ip string) {
	t.Helper()
	lease := models.IPLease{
		DeviceID: deviceID, MAC: "aabbccddee01", IPAddress: ip,
		VLANID: models.VLANQuarantine, IsCurrent: true, LeaseStart: time.Now().UTC(),
	}
	if err := repository.CreateLease(db, &lease); err != nil {
		t.Fatalf("create lease: %v", err)
	}
}

// TestResolverRecordsDomainsAgainstTheLeaseHolder is the attribution rule: a query names an
// address, and the device holding that address right now is the one that asked.
func TestResolverRecordsDomainsAgainstTheLeaseHolder(t *testing.T) {
	db, obs, resolver, device := resolverFixture(t)
	leaseFor(t, db, device.ID, "192.168.5.42")

	at := time.Now().UTC()
	resolver.obs = system.ResolverObservations{Queries: []system.DNSQuery{
		{At: at, ClientIP: "192.168.5.42", Domain: "devs.tplinkcloud.com"},
		{At: at, ClientIP: "192.168.5.42", Domain: "pool.ntp.org"},
	}}

	result := observe(t, obs)
	if result.DomainsRecorded != 2 {
		t.Fatalf("DomainsRecorded = %d, want 2", result.DomainsRecorded)
	}

	domains, _, err := repository.ListDeviceDomains(db, device.ID, 50, 0)
	if err != nil {
		t.Fatalf("list domains: %v", err)
	}
	if len(domains) != 2 {
		t.Fatalf("got %d domain rows, want 2: %+v", len(domains), domains)
	}
	for _, d := range domains {
		if !d.IsNew {
			t.Errorf("%s is not flagged new; the new-domain view is how an operator notices it",
				d.Domain)
		}
		if d.QueryCount != 1 {
			t.Errorf("%s has QueryCount %d, want 1", d.Domain, d.QueryCount)
		}
	}
}

// TestResolverCountsRepeatsInsteadOfDuplicating: a device resolves the same name constantly, and
// one row per lookup would bury the interesting names under thousands of identical ones.
func TestResolverCountsRepeatsInsteadOfDuplicating(t *testing.T) {
	db, obs, resolver, device := resolverFixture(t)
	leaseFor(t, db, device.ID, "192.168.5.42")

	at := time.Now().UTC()
	resolver.obs = system.ResolverObservations{Queries: []system.DNSQuery{
		{At: at, ClientIP: "192.168.5.42", Domain: "devs.tplinkcloud.com"},
	}}
	observe(t, obs)
	resolver.obs.Queries[0].At = at.Add(time.Minute)
	observe(t, obs)
	observe(t, obs)

	domains, _, err := repository.ListDeviceDomains(db, device.ID, 50, 0)
	if err != nil {
		t.Fatalf("list domains: %v", err)
	}
	if len(domains) != 1 {
		t.Fatalf("got %d rows for one name: %+v", len(domains), domains)
	}
	if domains[0].QueryCount != 3 {
		t.Errorf("QueryCount = %d, want 3", domains[0].QueryCount)
	}
	if !domains[0].LastSeen.After(domains[0].FirstSeen) {
		t.Error("LastSeen did not move with the later lookup")
	}
}

// TestResolverDropsQueriesItCannotAttribute: an address no device currently holds is counted and
// discarded. Guessing would credit one device's lookups to whoever held the address before it —
// and on this appliance guest devices have leases and no device row at all.
func TestResolverDropsQueriesItCannotAttribute(t *testing.T) {
	db, obs, resolver, device := resolverFixture(t)
	leaseFor(t, db, device.ID, "192.168.5.42")

	resolver.obs = system.ResolverObservations{Queries: []system.DNSQuery{
		{At: time.Now().UTC(), ClientIP: "192.168.20.77", Domain: "guest-phone.example"},
	}}

	result := observe(t, obs)
	if result.UnattributedQueries != 1 {
		t.Errorf("UnattributedQueries = %d, want 1", result.UnattributedQueries)
	}
	if result.DomainsRecorded != 0 {
		t.Errorf("DomainsRecorded = %d; an unattributable query must not be recorded against "+
			"any device", result.DomainsRecorded)
	}
	var total int64
	db.Model(&models.DNSDomain{}).Count(&total)
	if total != 0 {
		t.Errorf("%d domain rows written for a device that does not exist", total)
	}
}

// TestResolverRecordsFingerprintsOncePerValue: a DHCP client re-announces its vendor class on
// every renewal, so appending each one would bury the device's real signals under duplicates.
func TestResolverRecordsFingerprintsOncePerValue(t *testing.T) {
	db, obs, resolver, device := resolverFixture(t)

	mac := models.DeviceMAC{
		DeviceID: device.ID, MAC: "aabbccddee01", FirstSeen: time.Now().UTC(),
	}
	if err := repository.CreateDeviceMAC(db, &mac); err != nil {
		t.Fatalf("create mac: %v", err)
	}

	at := time.Now().UTC()
	resolver.obs = system.ResolverObservations{Fingerprints: []system.DHCPFingerprint{
		{At: at, MAC: "aabbccddee01", Source: models.FingerprintDHCPVendorClass, Value: "TP-LINK"},
		{At: at, MAC: "aabbccddee01", Source: models.FingerprintDHCPParamList, Value: "1,3,6,15"},
	}}

	if result := observe(t, obs); result.FingerprintsRecorded != 2 {
		t.Fatalf("FingerprintsRecorded = %d, want 2", result.FingerprintsRecorded)
	}
	// A renewal replays the same values.
	if result := observe(t, obs); result.FingerprintsRecorded != 0 {
		t.Errorf("FingerprintsRecorded = %d on a replay, want 0", result.FingerprintsRecorded)
	}

	prints, _, err := repository.ListDeviceFingerprints(db, device.ID, 50, 0)
	if err != nil {
		t.Fatalf("list fingerprints: %v", err)
	}
	if len(prints) != 2 {
		t.Fatalf("got %d fingerprint rows, want 2: %+v", len(prints), prints)
	}
}

// TestResolverNeverWritesIntent is the §8 boundary. Observation feeds an operator's decision; it
// is not the decision. A device that resolved a camera vendor's cloud must not move segment, and
// must not queue a firewall change either.
func TestResolverNeverWritesIntent(t *testing.T) {
	db, obs, resolver, device := resolverFixture(t)
	leaseFor(t, db, device.ID, "192.168.5.42")

	before, err := repository.GetFirewallState(db)
	if err != nil {
		t.Fatalf("state: %v", err)
	}
	resolver.obs = system.ResolverObservations{Queries: []system.DNSQuery{
		{At: time.Now().UTC(), ClientIP: "192.168.5.42", Domain: "devs.tplinkcloud.com"},
	}}
	observe(t, obs)

	after, err := repository.GetFirewallState(db)
	if err != nil {
		t.Fatalf("state: %v", err)
	}
	if after.DesiredGeneration != before.DesiredGeneration {
		t.Errorf("desired generation moved %d -> %d; the observer must never write intent",
			before.DesiredGeneration, after.DesiredGeneration)
	}

	var reloaded models.Device
	if err := db.First(&reloaded, "id = ?", device.ID).Error; err != nil {
		t.Fatalf("reload device: %v", err)
	}
	if reloaded.VLANID != device.VLANID || reloaded.Classification != device.Classification {
		t.Errorf("the device was reclassified by an observation: %s/%d -> %s/%d",
			device.Classification, device.VLANID, reloaded.Classification, reloaded.VLANID)
	}
}

// TestResolverFailureDoesNotFailThePass: the log is optional enrichment. Losing it must not cost
// the station and lease reads, which are what keep device state current.
func TestResolverFailureDoesNotFailThePass(t *testing.T) {
	db, obs, resolver, device := resolverFixture(t)
	leaseFor(t, db, device.ID, "192.168.5.42")
	resolver.err = errors.New("dnsmasq log is not readable")

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	if _, err := obs.ObserveOnce(ctx); err != nil {
		t.Errorf("a resolver-log failure failed the whole observation pass: %v", err)
	}
}
