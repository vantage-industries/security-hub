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

type DiscoveryPacket struct {
	At       time.Time
	Protocol string
	SrcIP    string
	Payload  []byte
}

type DiscoveryListener interface {
	RecentAnnouncements(ctx context.Context, since time.Time, limit int) ([]DiscoveryPacket, error)
}

type FirewallRenderer interface {
	Render(ctx context.Context) (string, error)
	Apply(ctx context.Context, generation int, ruleset string) error
	Confirm(ctx context.Context, generation int)
	Installed(ctx context.Context) (bool, error)
	Rollback(ctx context.Context, generation int) error
}

type PSKAssignment struct {
	PSKID  string
	VLANID uint
}

type RadioSettings struct {
	Interface    string
	ConfigPath   string
	Readable     bool
	Unreadable   string
	SSID         string
	SecurityMode string // wpa2|wpa3|wpa2_wpa3_mixed
	PMFEnabled   bool
	PMFRequired  bool
	Channel      int
	Band         string // 2_4|5
}

type GuestCredential struct {
	Interface  string
	ConfigPath string
	SSID       string
	Passphrase string
	Readable   bool
	Unreadable string
}

type HostapdManager interface {
	RegisterPSK(ctx context.Context, deviceID, passphrase string) (pskID string, err error)
	SyncAssignments(ctx context.Context, assignments []PSKAssignment) error
	ConnectedStations(ctx context.Context) ([]Station, error)
	Deauthenticate(ctx context.Context, mac string) error
	RadioSettings(ctx context.Context) (RadioSettings, error)

	GuestRadioSettings(ctx context.Context) (RadioSettings, error)
	GuestCredential(ctx context.Context) (GuestCredential, error)
}

type Reservation struct {
	MAC       string
	IPAddress string
	VLANID    uint
	Hostname  string
}

type DHCPManager interface {
	SyncReservations(ctx context.Context, reservations []Reservation) error
	SyncBlockedDomains(ctx context.Context, domains []string) error
	ActiveLeases(ctx context.Context) ([]Lease, error)
}

type IDSStats struct {
	At              time.Time
	Available       bool
	RulesLoaded     int
	RulesFailed     int
	Alerts          uint64
	PacketsCaptured uint64
	PacketsDropped  uint64
	Uptime          time.Duration
}

type SuricataReader interface {
	Status(ctx context.Context) (ServiceStatus, error)
	Stats(ctx context.Context) (IDSStats, error)
	RecentEvents(ctx context.Context, since time.Time, limit int) ([]RawEvent, error)
	RecentTelemetry(ctx context.Context, since time.Time, limit int) ([]RawEvent, error)
}

type InternetWindowManager interface {
	GrantInternetWindow(ctx context.Context, vid uint, ip string, ttl time.Duration) error
	RevokeInternetWindow(ctx context.Context, vid uint, ip string) error
	ActiveWindows(ctx context.Context) ([]Window, error)
}

type OUIResolver interface {
	Lookup(ctx context.Context, mac string) (vendor string, randomized bool, err error)
}

type DNSQuery struct {
	At       time.Time
	ClientIP string
	Domain   string
}

type DHCPFingerprint struct {
	At     time.Time
	MAC    string
	Source string // dhcp_opt55|dhcp_opt60
	Value  string
}

type ResolverObservations struct {
	Queries      []DNSQuery
	Fingerprints []DHCPFingerprint
}

type ResolverLogReader interface {
	Observations(ctx context.Context, since time.Time, limit int) (ResolverObservations, error)
}

type Vulnerability struct {
	CVEID        string
	Published    time.Time
	LastModified time.Time
	Description  string
	CVSSScore    float64
	CVSSVector   string
	CVSSVersion  string // 3.1|3.0|2.0
	References   []string
}

type VulnerabilityQuery struct {
	Keywords []string
	Limit    int
}

type VulnerabilityResult struct {
	Query       string
	Total       int // what the catalogue says it holds, which may exceed len(Records)
	Records     []Vulnerability
	RetrievedAt time.Time
	Source      string // nvd|none
}

type CatalogStatus struct {
	Source      string
	Endpoint    string
	Reachable   bool
	Authorized  bool // an API key is in force, raising the request budget
	LastError   string
	LastQueryAt time.Time
	Queries     int
	Budget      string // human-readable description of the rate budget in force
}

type VulnerabilityCatalog interface {
	Search(ctx context.Context, q VulnerabilityQuery) (VulnerabilityResult, error)
	Status(ctx context.Context) (CatalogStatus, error)
}

type SecretProvider interface {
	DeviceKey(ctx context.Context, purpose string) ([]byte, error)
}

const (
	PurposeTOTPEncryption = "totp-encryption"
	PurposeCSRFSigning    = "csrf-signing"
)

type SystemController interface {
	FactoryReset(ctx context.Context) error
	Reboot(ctx context.Context) error
	Info(ctx context.Context) (HostInfo, error)
}

type PreflightCheck struct {
	Name     string
	Kind     string // binary|module|path|capability|backend
	OK       bool
	Optional bool   // a failed optional check does not clear PreflightReport.Ready
	Detail   string // human-readable context, e.g. what the missing piece gates
}

type PreflightReport struct {
	Backend  string
	Ready    bool // every non-optional check passed
	ProbedAt time.Time
	Checks   []PreflightCheck
}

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

type PreflightReporter interface {
	Preflight(ctx context.Context) (PreflightReport, error)
}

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

func FilterDiscoveryPackets(packets []DiscoveryPacket, since time.Time, limit int) []DiscoveryPacket {
	out := make([]DiscoveryPacket, 0, len(packets))
	for _, p := range packets {
		if p.At.After(since) {
			out = append(out, p)
		}
	}
	if limit > 0 && len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out
}
