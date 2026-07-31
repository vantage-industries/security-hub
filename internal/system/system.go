// Package system declares the boundary between SecurityHub and the operating system it runs on.
//
// This is the structural rule that keeps CLAUDE.md 13.13 satisfiable: every nft, hostapd, dnsmasq,
// ipset, Suricata and hardware interaction hides behind an interface declared here, with a
// synthetic implementation in internal/system/mock. Moving to real logic means writing a second
// implementation and touching neither handlers, services, nor the API contract — so `TODO(system)`
// never has to appear in internal/handlers, internal/service or internal/auth.
//
// Nothing in this package may invoke a real system command (CLAUDE.md 14).
package system

import (
	"context"
	"time"
)

// Station is a client currently associated with the access point.
type Station struct {
	MAC           string
	PSKID         string
	VLANID        uint
	SignalDBM     int
	ConnectedAt   time.Time
	RxBytes       uint64
	TxBytes       uint64
	IsAuthorized  bool
	LastActivity  time.Time
	SupportedPMF  bool
	NegotiatedAKM string // e.g. "wpa2-psk", "wpa3-sae"
}

// Lease is a DHCP lease as the DHCP server currently sees it. It is deliberately distinct from
// models.IPLease: this is the OS's view, which the service layer reconciles against the database.
type Lease struct {
	MAC       string
	IPAddress string
	VLANID    uint
	Hostname  string
	Starts    time.Time
	Ends      time.Time
	IsStatic  bool
}

// Window is an active timed internet grant. Expiry is enforced by the kernel (an ipset with a
// native timeout); the database only records intent.
type Window struct {
	IPAddress string
	ExpiresAt time.Time
}

// ServiceStatus describes a managed system service.
type ServiceStatus struct {
	Name      string
	Running   bool
	Enabled   bool
	Since     *time.Time
	Version   string
	LastError string
}

// RawEvent is one unparsed detection event. Parsing EVE JSON is out of scope this phase
// (CLAUDE.md 2, 14); the reader hands back opaque payloads.
type RawEvent struct {
	Timestamp time.Time
	EventType string
	Payload   string
}

// FirewallRenderer renders the nftables ruleset from the database and applies it atomically.
//
// The database is the source of truth and nftables is a rendered artifact — never the reverse
// (CLAUDE.md 1). Render must produce realistic, syntactically valid output even in the mock,
// because the UI previews it and it validates the materialisation logic; only Apply is stubbed.
type FirewallRenderer interface {
	Render(ctx context.Context) (string, error)
	Apply(ctx context.Context) (generation int, err error)
	Rollback(ctx context.Context, generation int) error
}

// HostapdManager controls hostapd: wpa_psk_file entries, dynamic VLAN assignment, PSK rotation.
//
// Device identity is anchored to the per-device PSK, not to a MAC address, because MAC
// randomisation breaks MAC-anchored identity (CLAUDE.md 1). GeneratePSK returns the secret to its
// caller exactly once; nothing persists it.
type HostapdManager interface {
	GeneratePSK(ctx context.Context, deviceID string) (psk string, pskID string, err error)
	RevokePSK(ctx context.Context, pskID string) error
	AssignVLAN(ctx context.Context, pskID string, vid uint) error
	Reload(ctx context.Context) error
	ConnectedStations(ctx context.Context) ([]Station, error)
}

// DHCPManager controls DHCP reservations and reports active leases.
type DHCPManager interface {
	SetReservation(ctx context.Context, mac, ip string, vid uint) error
	RemoveReservation(ctx context.Context, mac string) error
	ActiveLeases(ctx context.Context) ([]Lease, error)
}

// SuricataReader reports IDS/IPS health and recent raw events.
type SuricataReader interface {
	Status(ctx context.Context) (ServiceStatus, error)
	RecentEvents(ctx context.Context, since time.Time, limit int) ([]RawEvent, error)
}

// IpsetManager manages timed access windows via an ipset with a native timeout.
type IpsetManager interface {
	GrantInternetWindow(ctx context.Context, ip string, ttl time.Duration) error
	RevokeInternetWindow(ctx context.Context, ip string) error
	ActiveWindows(ctx context.Context) ([]Window, error)
}

// OUIResolver maps a MAC to a vendor.
//
// A locally administered address (first octet & 0x02) is randomised and carries no vendor
// information, so it must be reported as such without attempting a lookup. Otherwise the resolver
// performs a longest-prefix match in 36 -> 28 -> 24 bit order (CLAUDE.md 7, 13.12).
type OUIResolver interface {
	Lookup(ctx context.Context, mac string) (vendor string, randomized bool, err error)
}

// SecretProvider supplies device-local key material, derived per purpose.
//
// It exists so that internal/auth can encrypt TOTP secrets and sign CSRF tokens without owning any
// OS or hardware concern — which is what keeps `TODO(system)` out of internal/auth and satisfies
// CLAUDE.md 13.13. See DECISIONS.md A17.
//
// purpose is a stable domain-separation label, e.g. "totp-encryption" or "csrf-signing". Distinct
// purposes must yield independent keys.
type SecretProvider interface {
	DeviceKey(ctx context.Context, purpose string) ([]byte, error)
}

// Purposes for SecretProvider.DeviceKey. Declared here so the label is never spelled twice.
const (
	PurposeTOTPEncryption = "totp-encryption"
	PurposeCSRFSigning    = "csrf-signing"
)

// SystemController performs whole-appliance operations. See DECISIONS.md A24.
//
// Both operations are destructive and owner-only, and both are audited by the caller. Per
// CLAUDE.md 14 the mock never invokes a real system command.
type SystemController interface {
	FactoryReset(ctx context.Context) error
	Reboot(ctx context.Context) error
	Info(ctx context.Context) (HostInfo, error)
}

// HostInfo describes the appliance itself, for GET /system/status.
type HostInfo struct {
	Version   string
	Hostname  string
	BootedAt  time.Time
	Uptime    time.Duration
	LoadAvg1  float64
	MemTotal  uint64
	MemFree   uint64
	DiskTotal uint64
	DiskFree  uint64
}
