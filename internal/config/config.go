// Package config loads the application configuration from config.yaml with environment
// overrides, and validates the invariants the rest of the system relies on.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/spf13/viper"
)

// Environment names. The value gates development-only behaviour such as `make seed-dev`.
const (
	EnvDevelopment = "development"
	EnvProduction  = "production"
)

// placeholderDeviceKey is the value shipped in config.yaml. Booting production with it still in
// place would mean every hub derives identical TOTP-encryption and CSRF-signing keys, so
// Validate rejects it. See DECISIONS.md A45.
const placeholderDeviceKey = "CHANGE-ME-development-only-device-key"

type Config struct {
	Environment string        `mapstructure:"environment"`
	Server      ServerConfig  `mapstructure:"server"`
	Database    DBConfig      `mapstructure:"database"`
	CORS        CORSConfig    `mapstructure:"cors"`
	Auth        AuthConfig    `mapstructure:"auth"`
	Audit       AuditConfig   `mapstructure:"audit"`
	Secrets     SecretsConfig `mapstructure:"secrets"`
}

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

// DSN builds the connection string. The pragmas are not optional: without foreign_keys(1) every
// ON DELETE CASCADE declared in the models silently does nothing (CLAUDE.md 3.2).
func (c DBConfig) DSN() string {
	return "file:" + c.Path +
		"?_pragma=foreign_keys(1)" +
		"&_pragma=journal_mode(WAL)" +
		"&_pragma=busy_timeout(5000)" +
		"&_pragma=synchronous(NORMAL)"
}

type CORSConfig struct {
	// Exact origins only. A wildcard is invalid alongside AllowCredentials and Validate rejects it.
	AllowedOrigins []string `mapstructure:"allowed_origins"`
}

type AuthConfig struct {
	SessionIdleMinutes   int `mapstructure:"session_idle_minutes"`
	SessionAbsoluteHours int `mapstructure:"session_absolute_hours"`
	// LoginTimingFloorMS pads every login response to a constant floor so account existence
	// cannot be timed (CLAUDE.md 6.2).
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
	// DeviceKey is the root from which every device-local key is derived (TOTP encryption,
	// CSRF signing), via system.SecretProvider.
	DeviceKey string `mapstructure:"device_key"`
}

// Load reads config.yaml from the given directories, applies SECURITYHUB_-prefixed environment
// overrides, and validates the result. A missing config file is not an error — defaults plus
// environment variables are enough to boot in development.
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
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func setDefaults(v *viper.Viper) {
	v.SetDefault("environment", EnvDevelopment)

	v.SetDefault("server.host", "0.0.0.0")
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
}

// IsDevelopment reports whether development-only features may run. `make seed-dev` and any other
// non-production affordance must gate on this and refuse otherwise (CLAUDE.md 9).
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

	// A wildcard origin is invalid with AllowCredentials and would let any site drive the hub
	// with the user's cookie (CLAUDE.md 10). Reject it at startup rather than at request time.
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
	// CLAUDE.md 6.2: minimum 12 characters, maximum 256 to bound the Argon2id hashing cost.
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

	// DECISIONS.md A45: a known device key means every hub derives identical TOTP-encryption and
	// CSRF-signing material. Tolerated in development so the tree runs out of the box; never in
	// production.
	if !c.IsDevelopment() {
		if c.Secrets.DeviceKey == "" || c.Secrets.DeviceKey == placeholderDeviceKey {
			errs = append(errs, errors.New("secrets.device_key must be set to a unique value outside development"))
		}
	}

	return errors.Join(errs...)
}
