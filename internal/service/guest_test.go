package service_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"security-hub/internal/models"
	"security-hub/internal/service"
	"security-hub/internal/system"
)

type stubDHCP struct {
	system.DHCPManager
	leases []system.Lease
}

func (s *stubDHCP) ActiveLeases(context.Context) ([]system.Lease, error) { return s.leases, nil }

type unreadableGuestHostapd struct {
	system.HostapdManager
	reason string
}

func (u *unreadableGuestHostapd) GuestCredential(context.Context) (system.GuestCredential, error) {
	return system.GuestCredential{Interface: "wlan0", Unreadable: u.reason}, nil
}

func TestGuestClientsListOnlyGuestLeasesNoDeviceClaims(t *testing.T) {
	db := newServiceDB(t)
	device := seedTopology(t, db)

	mac := "aabbccddeeff"
	if err := db.Create(&models.DeviceMAC{
		DeviceID: device.ID, MAC: mac, FirstSeen: time.Now().UTC(),
	}).Error; err != nil {
		t.Fatalf("seed device mac: %v", err)
	}

	deps := newDeps(t, db)
	deps.DHCP = &stubDHCP{DHCPManager: deps.DHCP, leases: []system.Lease{
		{MAC: "7811dcaabb01", IPAddress: "192.168.20.30", VLANID: models.VLANGuest,
			Hostname: "visitor-phone", Starts: time.Now().UTC()},
		{MAC: "0a1b2c3d4e5f", IPAddress: "192.168.20.11", VLANID: models.VLANGuest,
			Starts: time.Now().UTC()},
		{MAC: "b827eb010203", IPAddress: "192.168.50.12", VLANID: models.VLANIoT,
			Starts: time.Now().UTC()},
		{MAC: mac, IPAddress: "192.168.20.99", VLANID: models.VLANGuest, Starts: time.Now().UTC()},
	}}
	svc := service.NewNetworkService(deps, startReconciler(t, deps))

	clients, err := svc.GuestClients(context.Background())
	if err != nil {
		t.Fatalf("guest clients: %v", err)
	}

	if len(clients) != 2 {
		t.Fatalf("got %d clients, want 2 (the iot lease and the lease an enrolled device holds "+
			"must both be excluded): %+v", len(clients), clients)
	}
	if clients[0].IPAddress != "192.168.20.11" || clients[1].IPAddress != "192.168.20.30" {
		t.Errorf("clients are not ordered by address: %s, %s",
			clients[0].IPAddress, clients[1].IPAddress)
	}
	if !clients[0].Randomized {
		t.Error("0a:1b:... has the locally administered bit set and was not reported as randomised")
	}
	if clients[1].Hostname != "visitor-phone" {
		t.Errorf("hostname = %q, want the name dnsmasq recorded", clients[1].Hostname)
	}
}

func TestGuestCredentialAuditsTheRevealWithoutThePassphrase(t *testing.T) {
	svc, db := wifiFixture(t)

	cred, err := svc.GuestCredential(context.Background(), testActor())
	if err != nil {
		t.Fatalf("guest credential: %v", err)
	}
	if cred.Passphrase == "" || cred.SSID == "" {
		t.Fatalf("credential is incomplete: %+v", cred)
	}
	if !strings.Contains(cred.QRPayload, "S:"+cred.SSID) ||
		!strings.Contains(cred.QRPayload, "P:"+cred.Passphrase) {
		t.Errorf("QR payload does not carry the SSID and passphrase: %q", cred.QRPayload)
	}

	var entries []models.AuditLog
	if err := db.Where("action = ?", "wifi.guest_credential_read").Find(&entries).Error; err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("got %d audit entries, want 1", len(entries))
	}
	if strings.Contains(entries[0].Details, cred.Passphrase) {
		t.Error("the passphrase reached the audit details")
	}
}

func TestGuestCredentialReportsWhyItCouldNotBeRead(t *testing.T) {
	db := newServiceDB(t)
	seedTopology(t, db)

	deps := newDeps(t, db)
	deps.Hostapd = &unreadableGuestHostapd{
		HostapdManager: deps.Hostapd,
		reason:         "the guest BSS declares wpa_psk, a raw 64-hex key with no passphrase to show",
	}
	svc := service.NewNetworkService(deps, startReconciler(t, deps))

	_, err := svc.GuestCredential(context.Background(), testActor())
	if !errors.Is(err, service.ErrGuestSecretUnreadable) {
		t.Fatalf("got %v, want ErrGuestSecretUnreadable", err)
	}
	if !strings.Contains(err.Error(), "wpa_psk") {
		t.Errorf("the reason was dropped: %v", err)
	}
}

func TestClassifyRefusesTheGuestSegment(t *testing.T) {
	db := newServiceDB(t)
	device := seedTopology(t, db)

	guest := models.VLAN{
		VID: models.VLANGuest, Name: "guest", DisplayName: "Guest",
		SubnetCIDR: "192.168.20.0/24", GatewayIP: "192.168.20.1",
		DHCPPoolStart: "192.168.20.10", DHCPPoolEnd: "192.168.20.99",
		InterfaceName: "wlan0", IsDeployed: true,
	}
	if err := db.Create(&guest).Error; err != nil {
		t.Fatalf("seed guest vlan: %v", err)
	}

	deps := newDeps(t, db)
	svc := service.NewClassificationService(deps, startReconciler(t, deps))

	if _, err := classifyUnderDeadline(t, svc, service.ClassifyRequest{
		DeviceID: device.ID, TargetVLANID: models.VLANGuest,
		By: models.ByUser, Actor: testActor(),
	}); !errors.Is(err, service.ErrVLANNotAssignable) {
		t.Fatalf("got %v, want ErrVLANNotAssignable", err)
	}

	var moved models.Device
	if err := db.First(&moved, "id = ?", device.ID).Error; err != nil {
		t.Fatalf("reload device: %v", err)
	}
	if moved.VLANID == models.VLANGuest {
		t.Error("the device was moved into the guest segment anyway")
	}
}
