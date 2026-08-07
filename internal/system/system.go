// Nothing in this package may invoke a real system command.
package system

import (
	"context"
	"time"
)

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

type Lease struct {
	MAC       string
	IPAddress string
	VLANID    uint
	Hostname  string
	Starts    time.Time
	Ends      time.Time
	IsStatic  bool
}

type Window struct {
	VLANID    uint
	IPAddress string
	ExpiresAt time.Time
}

type ServiceStatus struct {
	Name      string
	Running   bool
	Enabled   bool
	Since     *time.Time
	Version   string
	LastError string
}
type RawEvent struct {
	Timestamp time.Time
	EventType string
	Payload   string
}

type FirewallRenderer interface {
	Render(ctx context.Context) (string, error)
	// Apply installs ruleset as generation. The caller — the reconciler — owns rendering and
	// all generation bookkeeping; Apply's only job is the OS mutation, told which generation
	// it is installing rather than inventing one. It must not touch the database: the real
	// implementation is a subprocess exec, and holding the single SQLite connection across it
	// would wedge the appliance.
	Apply(ctx context.Context, generation int, ruleset string) error
	// Confirm makes the last Apply permanent. Between Apply and Confirm the implementation may
	// hold a dead-man switch that restores the previous ruleset automatically — the protection
	// against a ruleset that severs the very path an operator would use to undo it. The caller
	// confirms only after it has durably recorded the generation, which it can only do if the
	// appliance is still reachable. An implementation with no such switch may do nothing.
	Confirm(ctx context.Context, generation int)
	// Installed reports whether the ruleset this renderer applied is still present in the
	// kernel. Anything else on the appliance can flush it — a vendor boot script, an operator
	// with nft — and the reconciler would otherwise never notice, because its own generation
	// counter still says the work is done. An implementation with nothing to check says true.
	Installed(ctx context.Context) (bool, error)
	Rollback(ctx context.Context, generation int) error
}

// PSKAssignment is one entry of the desired wpa_psk_file: which segment a PSK steers into.
type PSKAssignment struct {
	PSKID  string
	VLANID uint
}

// HostapdManager controls the access point: minting per-device credentials, declaring which
// segment each steers into, and reporting who is associated.
//
// SyncAssignments replaces the original RevokePSK/AssignVLAN/Reload trio. The wpa_psk_file is
// rendered whole from the given set, so revocation is the absence of an entry rather than an
// edit, and the file cannot accumulate credentials for devices that no longer exist.
//
// GeneratePSK deliberately does not write anything. It mints the secret, hands it to the caller
// once, and holds it until the next SyncAssignments places it in the file — which keeps it out
// of the database (where it must never be) and out of the caller's transaction (where a file
// write and a daemon reload must never be). A crash before that convergence loses the secret,
// and the device needs another rotation: the fail-safe direction, since the alternative is a
// credential nobody can account for.
type HostapdManager interface {
	GeneratePSK(ctx context.Context, deviceID string) (psk string, pskID string, err error)
	SyncAssignments(ctx context.Context, assignments []PSKAssignment) error
	ConnectedStations(ctx context.Context) ([]Station, error)
}

// Reservation is one static address assignment: this MAC always gets this address.
type Reservation struct {
	MAC       string
	IPAddress string
	VLANID    uint
	Hostname  string
}

// DHCPManager controls DHCP reservations and reports active leases.
//
// Reservations are declared as a whole set rather than one at a time. The original interface
// had SetReservation/RemoveReservation, but dnsmasq's reservation file is a rendered artifact
// like every other piece of kernel-adjacent state here: writing it wholesale from the database
// is simpler than a read-modify-write per device, and it is self-healing — a file lost to a
// reflash or edited by hand converges back on the next pass instead of drifting forever.
type DHCPManager interface {
	SyncReservations(ctx context.Context, reservations []Reservation) error
	ActiveLeases(ctx context.Context) ([]Lease, error)
}

// SuricataReader reports IDS/IPS health and recent raw events.
type SuricataReader interface {
	Status(ctx context.Context) (ServiceStatus, error)
	RecentEvents(ctx context.Context, since time.Time, limit int) ([]RawEvent, error)
}

// InternetWindowManager manages timed internet access, granted per device address within a
// segment. The database records the intent as a FirewallRule with ExpiresAt; this interface
// carries only the countdown, because a kernel set expires entries reliably across a hung
// process in a way a Go timer cannot.
//
// It was called IpsetManager while ipset was the assumed mechanism. The deployed appliance has
// no ipset binary and instead declares one timeout set per segment inside its nft table, so
// every method is scoped to a VLAN: a grant means "this address, in this segment, until then".
type InternetWindowManager interface {
	GrantInternetWindow(ctx context.Context, vid uint, ip string, ttl time.Duration) error
	RevokeInternetWindow(ctx context.Context, vid uint, ip string) error
	ActiveWindows(ctx context.Context) ([]Window, error)
}

// OUIResolver maps a MAC to a vendor.
//
// A locally administered address (first octet & 0x02) is randomised and carries no vendor
// information, so it must be reported as such without attempting a lookup. Otherwise the resolver
// performs a longest-prefix match in 36 -> 28 -> 24 bit order.
type OUIResolver interface {
	Lookup(ctx context.Context, mac string) (vendor string, randomized bool, err error)
}

// SecretProvider supplies device-local key material, derived per purpose.
//
// It exists so that internal/auth can encrypt TOTP secrets and sign CSRF tokens without owning any
// OS or hardware concern — which is what keeps `TODO(system)` out of internal/auth.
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

// SystemController performs whole-appliance operations.
//
// Both operations are destructive and owner-only, and both are audited by the caller. Per
// The mock never invokes a real system command.
type SystemController interface {
	FactoryReset(ctx context.Context) error
	Reboot(ctx context.Context) error
	Info(ctx context.Context) (HostInfo, error)
}

// PreflightCheck is one probed fact about the host: a binary, a kernel module, a filesystem
// path or a process capability.
type PreflightCheck struct {
	Name     string // e.g. "/usr/sbin/nft", "module:nf_tables", "path:/var/log/suricata/eve.json", "cap:net_admin"
	Kind     string // binary|module|path|capability|backend
	OK       bool
	Optional bool   // a failed optional check does not clear PreflightReport.Ready
	Detail   string // human-readable context, e.g. what the missing piece gates
}

// PreflightReport is the startup capability probe surfaced through GET /system/status. It turns
// "why did nothing happen" into a precise, named answer.
type PreflightReport struct {
	Backend  string
	Ready    bool // every non-optional check passed
	ProbedAt time.Time
	Checks   []PreflightCheck
}

// Finalize computes Ready from the checks and stamps ProbedAt if unset.
func (r *PreflightReport) Finalize(now time.Time) {
	r.Ready = true
	for _, c := range r.Checks {
		if !c.OK && !c.Optional {
			r.Ready = false
			break
		}
	}
	if r.ProbedAt.IsZero() {
		r.ProbedAt = now
	}
}

// PreflightReporter probes the host for everything the selected backend depends on.
type PreflightReporter interface {
	Preflight(ctx context.Context) (PreflightReport, error)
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
