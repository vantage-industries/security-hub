package config

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/spf13/viper"
)

const (
	EnvDevelopment = "development"
	EnvProduction  = "production"
)

const placeholderDeviceKey = "CHANGE-ME-development-only-device-key"

const (
	BackendMock  = "mock"
	BackendLinux = "linux"
)

type Config struct {
	Environment string        `mapstructure:"environment"`
	Server      ServerConfig  `mapstructure:"server"`
	Database    DBConfig      `mapstructure:"database"`
	CORS        CORSConfig    `mapstructure:"cors"`
	Auth        AuthConfig    `mapstructure:"auth"`
	Audit       AuditConfig   `mapstructure:"audit"`
	Secrets     SecretsConfig `mapstructure:"secrets"`
	System      SystemConfig  `mapstructure:"system"`
	Network     NetworkConfig `mapstructure:"network"`
	IDS         IDSConfig     `mapstructure:"ids"`
	CVE         CVEConfig     `mapstructure:"cve"`
	SourceFile  string        `mapstructure:"-"`
}

const (
	CVESourceNVD  = "nvd"
	CVESourceNone = "none"
)

type CVEConfig struct {
	Enabled               bool    `mapstructure:"enabled"`
	Source                string  `mapstructure:"source"` // nvd|none
	NVDBaseURL            string  `mapstructure:"nvd_base_url"`
	NVDAPIKey             string  `mapstructure:"nvd_api_key"`
	RequestTimeoutSeconds int     `mapstructure:"request_timeout_seconds"`
	MaxResultsPerDevice   int     `mapstructure:"max_results_per_device"`
	MinCVSS               float64 `mapstructure:"min_cvss"`
	RefreshHours          int     `mapstructure:"refresh_hours"` // 0 disables the background sweep
	SweepBatch            int     `mapstructure:"sweep_batch"`   // devices refreshed per sweep
}

func (c CVEConfig) RequestTimeout() time.Duration {
	return time.Duration(c.RequestTimeoutSeconds) * time.Second
}

func (c CVEConfig) RefreshInterval() time.Duration {
	return time.Duration(c.RefreshHours) * time.Hour
}

func (c CVEConfig) SweepEnabled() bool { return c.Enabled && c.RefreshHours > 0 }

type IDSConfig struct {
	PollSeconds      int    `mapstructure:"poll_seconds"`
	LookbackSeconds  int    `mapstructure:"lookback_seconds"`
	MaxEventsPerPass int    `mapstructure:"max_events_per_pass"`
	AutoQuarantine   bool   `mapstructure:"auto_quarantine"`
	QuarantineAtOr   string `mapstructure:"auto_quarantine_severity"`
}

func (c IDSConfig) PollInterval() time.Duration {
	return time.Duration(c.PollSeconds) * time.Second
}

func (c IDSConfig) Lookback() time.Duration {
	return time.Duration(c.LookbackSeconds) * time.Second
}

var severities = []string{"info", "low", "medium", "high", "critical"}

type SystemConfig struct {
	Backend               string            `mapstructure:"backend"`
	Paths                 SystemPathsConfig `mapstructure:"paths"`
	HostapdInterface      string            `mapstructure:"hostapd_interface"`
	HostapdGuestInterface string            `mapstructure:"hostapd_guest_interface"`
	NftFamily             string            `mapstructure:"nft_family"`
	NftTable              string            `mapstructure:"nft_table"`
	RetireNftFamily       string            `mapstructure:"retire_nft_family"`
	RetireNftTable        string            `mapstructure:"retire_nft_table"`

	FirewallGenerationDir  string `mapstructure:"firewall_generation_dir"`
	FirewallConfirmSeconds int    `mapstructure:"firewall_confirm_seconds"`

	ReconcileWaitMS          int `mapstructure:"reconcile_wait_ms"`
	ReconcileIntervalSeconds int `mapstructure:"reconcile_interval_seconds"`
	ObserveIntervalSeconds   int `mapstructure:"observe_interval_seconds"`
}

func (c SystemConfig) ObserveInterval() time.Duration {
	return time.Duration(c.ObserveIntervalSeconds) * time.Second
}

func (c SystemConfig) FirewallConfirmWindow() time.Duration {
	return time.Duration(c.FirewallConfirmSeconds) * time.Second
}

func (c SystemConfig) ReconcileWait() time.Duration {
	return time.Duration(c.ReconcileWaitMS) * time.Millisecond
}

func (c SystemConfig) ReconcileInterval() time.Duration {
	return time.Duration(c.ReconcileIntervalSeconds) * time.Second
}

type SystemPathsConfig struct {
	DnsmasqLeases       string `mapstructure:"dnsmasq_leases"`
	SuricataEve         string `mapstructure:"suricata_eve"`
	DnsmasqLog          string `mapstructure:"dnsmasq_log"`
	DnsmasqReservations string `mapstructure:"dnsmasq_reservations"`
	DnsmasqBlocklist    string `mapstructure:"dnsmasq_blocklist"`
	DnsmasqPID          string `mapstructure:"dnsmasq_pid"`
	HostapdControl      string `mapstructure:"hostapd_control"`
	HostapdPSKFile      string `mapstructure:"hostapd_psk_file"`
}

type NetworkConfig struct {
	WANInterface         string   `mapstructure:"wan_interface"`
	DNSInterception      bool     `mapstructure:"dns_interception"`
	ManagementInterfaces []string `mapstructure:"management_interfaces"`
	ManagementVLAN       uint     `mapstructure:"management_vlan"`
	ManagementPorts      []int    `mapstructure:"management_ports"`
	IDSQueue             int      `mapstructure:"ids_queue"`
}

var ifaceName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,15}$`)

type ServerConfig struct {
	Host                   string `mapstructure:"host"`
	Port                   int    `mapstructure:"port"`
	ReadTimeoutSeconds     int    `mapstructure:"read_timeout_seconds"`
	WriteTimeoutSeconds    int    `mapstructure:"write_timeout_seconds"`
	ShutdownTimeoutSeconds int    `mapstructure:"shutdown_timeout_seconds"`
	BodyLimit              string `mapstructure:"body_limit"`
}

func (c ServerConfig) Address() string { return fmt.Sprintf("%s:%d", c.Host, c.Port) }

func (c ServerConfig) ReadTimeout() time.Duration {
	return time.Duration(c.ReadTimeoutSeconds) * time.Second
}

func (c ServerConfig) WriteTimeout() time.Duration {
	return time.Duration(c.WriteTimeoutSeconds) * time.Second
}

func (c ServerConfig) ShutdownTimeout() time.Duration {
	return time.Duration(c.ShutdownTimeoutSeconds) * time.Second
}

type DBConfig struct {
	Path string `mapstructure:"path"`
}

func (c DBConfig) DSN() string {
	return "file:" + c.Path +
		"?_pragma=foreign_keys(1)" +
		"&_pragma=journal_mode(WAL)" +
		"&_pragma=busy_timeout(5000)" +
		"&_pragma=synchronous(NORMAL)"
}

type CORSConfig struct {
	AllowedOrigins []string `mapstructure:"allowed_origins"`
}

type AuthConfig struct {
	SessionIdleMinutes   int             `mapstructure:"session_idle_minutes"`
	SessionAbsoluteHours int             `mapstructure:"session_absolute_hours"`
	LoginTimingFloorMS   int             `mapstructure:"login_timing_floor_ms"`
	LockoutThreshold     int             `mapstructure:"lockout_threshold"`
	LockoutMinutes       int             `mapstructure:"lockout_minutes"`
	BackoffAfterFailures int             `mapstructure:"backoff_after_failures"`
	PasswordMinLength    int             `mapstructure:"password_min_length"`
	PasswordMaxLength    int             `mapstructure:"password_max_length"`
	RateLimit            RateLimitConfig `mapstructure:"rate_limit"`
}

func (c AuthConfig) SessionIdle() time.Duration {
	return time.Duration(c.SessionIdleMinutes) * time.Minute
}

func (c AuthConfig) SessionAbsolute() time.Duration {
	return time.Duration(c.SessionAbsoluteHours) * time.Hour
}

func (c AuthConfig) LoginTimingFloor() time.Duration {
	return time.Duration(c.LoginTimingFloorMS) * time.Millisecond
}

func (c AuthConfig) LockoutDuration() time.Duration {
	return time.Duration(c.LockoutMinutes) * time.Minute
}

type RateLimitConfig struct {
	LoginPerMinute int `mapstructure:"login_per_minute"`
	LoginPerHour   int `mapstructure:"login_per_hour"`
}

type AuditConfig struct {
	RetentionDays int `mapstructure:"retention_days"`
}

type SecretsConfig struct {
	DeviceKey string `mapstructure:"device_key"`
}

func Load(paths ...string) (*Config, error) {
	v := viper.New()
	v.SetConfigName("config")
	v.SetConfigType("yaml")
	if len(paths) == 0 {
		paths = []string{"."}
	}
	for _, p := range paths {
		v.AddConfigPath(p)
	}

	setDefaults(v)

	v.SetEnvPrefix("SECURITYHUB")
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	v.AutomaticEnv()

	if err := v.ReadInConfig(); err != nil {
		var notFound viper.ConfigFileNotFoundError
		if !errors.As(err, &notFound) {
			return nil, fmt.Errorf("read config: %w", err)
		}
	}

	var cfg Config
	if err := v.Unmarshal(&cfg); err != nil {
		return nil, fmt.Errorf("unmarshal config: %w", err)
	}
	cfg.SourceFile = v.ConfigFileUsed()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func setDefaults(v *viper.Viper) {
	v.SetDefault("environment", EnvDevelopment)

	v.SetDefault("server.host", "127.0.0.1")
	v.SetDefault("server.port", 8080)
	v.SetDefault("server.read_timeout_seconds", 15)
	v.SetDefault("server.write_timeout_seconds", 30)
	v.SetDefault("server.shutdown_timeout_seconds", 10)
	v.SetDefault("server.body_limit", "1M")

	v.SetDefault("database.path", "securityhub.db")

	v.SetDefault("cors.allowed_origins", []string{"http://localhost:5173", "http://localhost:3000"})

	v.SetDefault("auth.session_idle_minutes", 30)
	v.SetDefault("auth.session_absolute_hours", 12)
	v.SetDefault("auth.login_timing_floor_ms", 750)
	v.SetDefault("auth.lockout_threshold", 10)
	v.SetDefault("auth.lockout_minutes", 15)
	v.SetDefault("auth.backoff_after_failures", 3)
	v.SetDefault("auth.password_min_length", 12)
	v.SetDefault("auth.password_max_length", 256)
	v.SetDefault("auth.rate_limit.login_per_minute", 10)
	v.SetDefault("auth.rate_limit.login_per_hour", 60)

	v.SetDefault("audit.retention_days", 365)
	v.SetDefault("system.backend", BackendMock)
	v.SetDefault("system.hostapd_interface", "wlan1")
	v.SetDefault("system.hostapd_guest_interface", "wlan0")
	v.SetDefault("system.nft_family", "inet")
	v.SetDefault("system.nft_table", "securityhub")
	v.SetDefault("system.retire_nft_family", "ip")
	v.SetDefault("system.retire_nft_table", "")
	v.SetDefault("system.firewall_generation_dir", "/var/lib/securityhub/generations")
	v.SetDefault("system.firewall_confirm_seconds", 60)
	v.SetDefault("system.reconcile_wait_ms", 2000)
	v.SetDefault("system.reconcile_interval_seconds", 30)
	v.SetDefault("system.observe_interval_seconds", 15)
	v.SetDefault("system.paths.dnsmasq_leases", "/var/lib/misc/dnsmasq.leases")
	v.SetDefault("system.paths.dnsmasq_reservations", "/var/lib/securityhub/rendered/reservations")
	v.SetDefault("system.paths.dnsmasq_blocklist", "/var/lib/securityhub/rendered/blocked-domains")
	v.SetDefault("system.paths.dnsmasq_pid", "/run/dnsmasq.pid")
	v.SetDefault("system.paths.suricata_eve", "/var/log/suricata/eve.json")
	v.SetDefault("system.paths.dnsmasq_log", "/var/log/dnsmasq.log")
	v.SetDefault("system.paths.hostapd_control", "/var/run/hostapd")
	v.SetDefault("system.paths.hostapd_psk_file", "/var/lib/securityhub/rendered/wpa-psk")

	v.SetDefault("network.wan_interface", "eth0")
	v.SetDefault("network.dns_interception", true)
	v.SetDefault("network.management_interfaces", []string{"tailscale0"})
	v.SetDefault("network.management_vlan", 10)
	v.SetDefault("network.management_ports", []int{22, 80, 443})
	v.SetDefault("network.ids_queue", 0)

	v.SetDefault("ids.poll_seconds", 15)
	v.SetDefault("ids.lookback_seconds", 300)
	v.SetDefault("ids.max_events_per_pass", 500)
	v.SetDefault("ids.auto_quarantine", true)
	v.SetDefault("ids.auto_quarantine_severity", "critical")

	v.SetDefault("cve.enabled", true)
	v.SetDefault("cve.source", CVESourceNVD)
	v.SetDefault("cve.nvd_base_url", "https://services.nvd.nist.gov/rest/json/cves/2.0")
	v.SetDefault("cve.nvd_api_key", "")
	v.SetDefault("cve.request_timeout_seconds", 20)
	v.SetDefault("cve.max_results_per_device", 50)
	v.SetDefault("cve.min_cvss", 0.0)
	v.SetDefault("cve.refresh_hours", 24)
	v.SetDefault("cve.sweep_batch", 10)

	v.SetDefault("secrets.device_key", placeholderDeviceKey)
}

func (c *Config) IsDevelopment() bool { return c.Environment == EnvDevelopment }

func (c *Config) Validate() error {
	var errs []error

	switch c.Environment {
	case EnvDevelopment, EnvProduction:
	default:
		errs = append(errs, fmt.Errorf("environment must be %q or %q, got %q",
			EnvDevelopment, EnvProduction, c.Environment))
	}

	if c.Server.Port < 1 || c.Server.Port > 65535 {
		errs = append(errs, fmt.Errorf("server.port out of range: %d", c.Server.Port))
	}
	if c.Database.Path == "" {
		errs = append(errs, errors.New("database.path must not be empty"))
	}

	for _, o := range c.CORS.AllowedOrigins {
		if o == "*" {
			errs = append(errs, errors.New(`cors.allowed_origins must not contain "*": a wildcard is invalid with credentials`))
			continue
		}
		u, err := url.Parse(o)
		if err != nil || u.Scheme == "" || u.Host == "" || u.Path != "" {
			errs = append(errs, fmt.Errorf("cors.allowed_origins: %q is not a bare scheme://host[:port] origin", o))
		}
	}

	if c.Auth.SessionIdleMinutes < 1 {
		errs = append(errs, errors.New("auth.session_idle_minutes must be at least 1"))
	}
	if c.Auth.SessionAbsoluteHours < 1 {
		errs = append(errs, errors.New("auth.session_absolute_hours must be at least 1"))
	}
	if c.Auth.SessionIdle() > c.Auth.SessionAbsolute() {
		errs = append(errs, errors.New("auth.session_idle_minutes must not exceed auth.session_absolute_hours"))
	}
	// Policy: minimum 12 characters, maximum 256 to bound the Argon2id hashing cost.
	if c.Auth.PasswordMinLength < 12 {
		errs = append(errs, fmt.Errorf("auth.password_min_length must be at least 12, got %d", c.Auth.PasswordMinLength))
	}
	if c.Auth.PasswordMaxLength > 256 || c.Auth.PasswordMaxLength <= c.Auth.PasswordMinLength {
		errs = append(errs, fmt.Errorf("auth.password_max_length must be > password_min_length and at most 256, got %d", c.Auth.PasswordMaxLength))
	}
	if c.Auth.LockoutThreshold < 1 {
		errs = append(errs, errors.New("auth.lockout_threshold must be at least 1"))
	}
	if c.Audit.RetentionDays < 1 {
		errs = append(errs, errors.New("audit.retention_days must be at least 1"))
	}

	switch c.System.Backend {
	case BackendMock, BackendLinux, "":
	default:
		errs = append(errs, fmt.Errorf("system.backend must be %q or %q, got %q",
			BackendMock, BackendLinux, c.System.Backend))
	}
	if c.System.FirewallConfirmSeconds < 0 {
		errs = append(errs, errors.New("system.firewall_confirm_seconds must not be negative"))
	}
	if c.System.ReconcileWaitMS < 0 {
		errs = append(errs, errors.New("system.reconcile_wait_ms must not be negative"))
	}
	if c.System.ReconcileIntervalSeconds < 1 {
		errs = append(errs, errors.New("system.reconcile_interval_seconds must be at least 1"))
	}
	if c.System.ObserveIntervalSeconds < 1 {
		errs = append(errs, errors.New("system.observe_interval_seconds must be at least 1"))
	}

	if c.IDS.PollSeconds < 1 {
		errs = append(errs, errors.New("ids.poll_seconds must be at least 1"))
	}
	if c.IDS.MaxEventsPerPass < 1 {
		errs = append(errs, errors.New("ids.max_events_per_pass must be at least 1"))
	}
	if c.IDS.Lookback() <= c.IDS.PollInterval() {
		errs = append(errs, fmt.Errorf(
			"ids.lookback_seconds (%d) must exceed ids.poll_seconds (%d), or a late pass skips events",
			c.IDS.LookbackSeconds, c.IDS.PollSeconds))
	}
	if !slices.Contains(severities, c.IDS.QuarantineAtOr) {
		errs = append(errs, fmt.Errorf("ids.auto_quarantine_severity must be one of %s, got %q",
			strings.Join(severities, ", "), c.IDS.QuarantineAtOr))
	}

	if c.System.HostapdInterface != "" && !ifaceName.MatchString(c.System.HostapdInterface) {
		errs = append(errs, fmt.Errorf(
			"system.hostapd_interface %q is not a valid interface name (1-15 chars, [A-Za-z0-9._-])",
			c.System.HostapdInterface))
	}
	if c.System.HostapdGuestInterface != "" &&
		!ifaceName.MatchString(c.System.HostapdGuestInterface) {
		errs = append(errs, fmt.Errorf(
			"system.hostapd_guest_interface %q is not a valid interface name "+
				"(1-15 chars, [A-Za-z0-9._-])", c.System.HostapdGuestInterface))
	}
	if c.System.HostapdGuestInterface != "" &&
		c.System.HostapdGuestInterface == c.System.HostapdInterface {
		errs = append(errs, fmt.Errorf(
			"system.hostapd_guest_interface must differ from system.hostapd_interface (both %q): "+
				"the guest SSID lives on its own radio, and pointing them at one interface would "+
				"report the per-device-PSK network's passphrase as the guest one",
			c.System.HostapdInterface))
	}

	for _, iface := range c.Network.ManagementInterfaces {
		if !ifaceName.MatchString(iface) {
			errs = append(errs, fmt.Errorf(
				"network.management_interfaces: %q is not a valid interface name", iface))
		}
	}
	for _, p := range c.Network.ManagementPorts {
		if p < 1 || p > 65535 {
			errs = append(errs, fmt.Errorf("network.management_ports: %d is out of range", p))
		}
	}
	if c.Network.IDSQueue < 0 || c.Network.IDSQueue > 65535 {
		errs = append(errs, fmt.Errorf("network.ids_queue out of range: %d", c.Network.IDSQueue))
	}

	if c.Network.WANInterface != "" && !ifaceName.MatchString(c.Network.WANInterface) {
		errs = append(errs, fmt.Errorf(
			"network.wan_interface %q is not a valid interface name (1-15 chars, [A-Za-z0-9._-])",
			c.Network.WANInterface))
	}

	switch c.CVE.Source {
	case CVESourceNVD, CVESourceNone, "":
	default:
		errs = append(errs, fmt.Errorf("cve.source must be %q or %q, got %q",
			CVESourceNVD, CVESourceNone, c.CVE.Source))
	}
	if c.CVE.Enabled && c.CVE.Source == CVESourceNVD {
		u, err := url.Parse(c.CVE.NVDBaseURL)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			errs = append(errs, fmt.Errorf(
				"cve.nvd_base_url must be an https URL, got %q: the catalogue is fetched over the "+
					"WAN and a plaintext endpoint would let anyone on the path decide which "+
					"advisories this appliance sees", c.CVE.NVDBaseURL))
		}
	}
	if c.CVE.RequestTimeoutSeconds < 1 {
		errs = append(errs, errors.New("cve.request_timeout_seconds must be at least 1"))
	}
	if c.CVE.MaxResultsPerDevice < 1 || c.CVE.MaxResultsPerDevice > 2000 {
		errs = append(errs, fmt.Errorf(
			"cve.max_results_per_device must be between 1 and 2000 (NVD's page limit), got %d",
			c.CVE.MaxResultsPerDevice))
	}
	if c.CVE.MinCVSS < 0 || c.CVE.MinCVSS > 10 {
		errs = append(errs, fmt.Errorf("cve.min_cvss must be between 0 and 10, got %v", c.CVE.MinCVSS))
	}
	if c.CVE.RefreshHours < 0 {
		errs = append(errs, errors.New("cve.refresh_hours must not be negative (0 disables the sweep)"))
	}
	if c.CVE.SweepBatch < 1 {
		errs = append(errs, errors.New("cve.sweep_batch must be at least 1"))
	}

	if !c.IsDevelopment() {
		if c.Secrets.DeviceKey == "" || c.Secrets.DeviceKey == placeholderDeviceKey {
			errs = append(errs, errors.New("secrets.device_key must be set to a unique value outside development"))
		}
	}

	return errors.Join(errs...)
}
