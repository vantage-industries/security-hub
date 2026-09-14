package service_test

import (
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"security-hub/internal/models"
	"security-hub/internal/repository"
	"security-hub/internal/service"
	"security-hub/internal/system"
	"security-hub/internal/system/mock"
)

func mdnsAnnouncement(t *testing.T, response bool) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{Response: response, Authoritative: response})
	b.EnableCompression()
	if err := b.StartAnswers(); err != nil {
		t.Fatal(err)
	}
	service := dnsmessage.MustNewName("_googlecast._tcp.local.")
	instance := dnsmessage.MustNewName("Living-Room-TV-3f2a._googlecast._tcp.local.")
	hdr := func(name dnsmessage.Name) dnsmessage.ResourceHeader {
		return dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET, TTL: 120}
	}
	if err := b.PTRResource(hdr(service), dnsmessage.PTRResource{PTR: instance}); err != nil {
		t.Fatal(err)
	}
	if err := b.TXTResource(hdr(instance), dnsmessage.TXTResource{TXT: []string{"id=abc", "md=Chromecast Ultra", "fn=Living Room TV"}}); err != nil {
		t.Fatal(err)
	}
	enum := dnsmessage.MustNewName("_services._dns-sd._udp.local.")
	if err := b.PTRResource(hdr(enum), dnsmessage.PTRResource{PTR: service}); err != nil {
		t.Fatal(err)
	}
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

const ssdpNotify = "NOTIFY * HTTP/1.1\r\n" +
	"HOST: 239.255.255.250:1900\r\n" +
	"NT: urn:dial-multiscreen-org:service:dial:1\r\n" +
	"NTS: ssdp:alive\r\n" +
	"SERVER: Linux/4.1.10 UPnP/1.0 Samsung Tizen/7.0\r\n" +
	"USN: uuid:0a1b::urn:dial-multiscreen-org:service:dial:1\r\n\r\n"

func TestParseDiscoveryFingerprintsFromMDNS(t *testing.T) {
	got := service.ParseDiscoveryFingerprints(system.DiscoveryPacket{
		Protocol: "mdns", SrcIP: "192.168.30.21", Payload: mdnsAnnouncement(t, true),
	})
	values := map[string]bool{}
	for _, fp := range got {
		if fp.Source != models.FingerprintMDNS || fp.SrcIP != "192.168.30.21" {
			t.Errorf("unexpected fingerprint %+v", fp)
		}
		values[fp.Value] = true
	}
	if len(got) != 2 || !values["_googlecast._tcp"] || !values["model=Chromecast Ultra"] {
		t.Errorf("got %+v, want the service type and the model, without the friendly name or the enumeration record", got)
	}

	if q := service.ParseDiscoveryFingerprints(system.DiscoveryPacket{
		Protocol: "mdns", SrcIP: "192.168.30.21", Payload: mdnsAnnouncement(t, false),
	}); len(q) != 0 {
		t.Errorf("a query produced fingerprints %+v; only what a device announces about itself counts", q)
	}
	if junk := service.ParseDiscoveryFingerprints(system.DiscoveryPacket{
		Protocol: "mdns", SrcIP: "192.168.30.21", Payload: []byte{0xff, 0x00, 0x13},
	}); len(junk) != 0 {
		t.Errorf("a malformed packet produced %+v", junk)
	}
}

func TestParseDiscoveryFingerprintsFromSSDP(t *testing.T) {
	got := service.ParseDiscoveryFingerprints(system.DiscoveryPacket{
		Protocol: "ssdp", SrcIP: "192.168.30.21", Payload: []byte(ssdpNotify),
	})
	if len(got) != 2 || got[0].Value != "server=Linux/4.1.10 UPnP/1.0 Samsung Tizen/7.0" ||
		got[1].Value != "nt=urn:dial-multiscreen-org:service:dial:1" {
		t.Errorf("got %+v", got)
	}

	byebye := []byte("NOTIFY * HTTP/1.1\r\nNT: urn:x\r\nNTS: ssdp:byebye\r\nSERVER: gone\r\n\r\n")
	if bye := service.ParseDiscoveryFingerprints(system.DiscoveryPacket{Protocol: "ssdp", SrcIP: "192.168.30.21", Payload: byebye}); len(bye) != 0 {
		t.Errorf("a byebye produced %+v", bye)
	}
}

func TestScoreDiscoveryFingerprints(t *testing.T) {
	cases := []struct {
		source, value, signature string
		confidence               float64
	}{
		{models.FingerprintMDNS, "_googlecast._tcp", "Google Cast device", 0.7},
		{models.FingerprintMDNS, "model=MacBookPro18,3", "Mac (MacBook)", 0.8},
		{models.FingerprintMDNS, "model=Chromecast Ultra", "Chromecast Ultra", 0.8},
		{models.FingerprintMDNS, "_workstation._tcp", "", 0.3},
		{models.FingerprintSSDP, "server=Linux/4.1.10 UPnP/1.0 Samsung Tizen/7.0", "Samsung device", 0.6},
		{models.FingerprintSSDP, "nt=urn:dial-multiscreen-org:service:dial:1", "Casting target (DIAL)", 0.5},
		{models.FingerprintSSDP, "user-agent=Mozilla/5.0 (Linux; Android 14)", "Android 14", 0.6},
	}
	for _, c := range cases {
		got := service.ScoreFingerprint(c.source, c.value)
		if got.Signature != c.signature || got.Confidence != c.confidence {
			t.Errorf("%s %q = %+v, want %q at %.1f", c.source, c.value, got, c.signature, c.confidence)
		}
	}
}

func TestObserverRecordsDiscoveryFingerprints(t *testing.T) {
	db := newServiceDB(t)
	device := seedTopology(t, db)
	deps := newDeps(t, db)
	discovery := mock.NewDiscoveryListener()
	deps.Discovery = discovery
	obs := service.NewDeviceObserver(deps, service.ObserverConfig{})

	lease, err := repository.GetCurrentDeviceLease(db, device.ID)
	if err != nil {
		t.Fatalf("current lease: %v", err)
	}
	now := time.Now().UTC()
	discovery.Publish(
		system.DiscoveryPacket{At: now, Protocol: "mdns", SrcIP: lease.IPAddress, Payload: mdnsAnnouncement(t, true)},
		system.DiscoveryPacket{At: now, Protocol: "ssdp", SrcIP: lease.IPAddress, Payload: []byte(ssdpNotify)},
	)

	if first := observe(t, obs); first.FingerprintsRecorded != 4 {
		t.Fatalf("first pass recorded %d fingerprints, want 4", first.FingerprintsRecorded)
	}
	if again := observe(t, obs); again.FingerprintsRecorded != 0 {
		t.Errorf("second pass recorded %d, want 0", again.FingerprintsRecorded)
	}
}
