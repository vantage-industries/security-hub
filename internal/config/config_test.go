package config

import (
	"strings"
	"testing"
)

// valid returns a Config that passes Validate, so each test can perturb exactly one field.
func valid() *Config {
	return &Config{
		Environment: EnvProduction,
		Server:      ServerConfig{Host: "0.0.0.0", Port: 8080},
		Database:    DBConfig{Path: "securityhub.db"},
		CORS:        CORSConfig{AllowedOrigins: []string{"http://localhost:5173"}},
		Auth: AuthConfig{
			SessionIdleMinutes:   30,
			SessionAbsoluteHours: 12,
			LockoutThreshold:     10,
			PasswordMinLength:    12,
			PasswordMaxLength:    256,
		},
		Audit: AuditConfig{RetentionDays: 365},
		System: SystemConfig{
			ReconcileWaitMS: 2000, ReconcileIntervalSeconds: 30, ObserveIntervalSeconds: 15,
		},
		IDS: IDSConfig{
			PollSeconds: 15, LookbackSeconds: 300, MaxEventsPerPass: 500,
			AutoQuarantine: true, QuarantineAtOr: "critical",
		},
		CVE: CVEConfig{
			Enabled: true, Source: CVESourceNVD,
			NVDBaseURL:            "https://services.nvd.nist.gov/rest/json/cves/2.0",
			RequestTimeoutSeconds: 20, MaxResultsPerDevice: 50, RefreshHours: 24, SweepBatch: 10,
		},
		Secrets: SecretsConfig{DeviceKey: "a-real-unique-key"},
	}
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*Config)
		wantErr string // substring; empty means the config must validate
	}{
		{name: "baseline"},
		{
			name:    "wildcard CORS origin is rejected",
			mutate:  func(c *Config) { c.CORS.AllowedOrigins = []string{"*"} },
			wantErr: "wildcard",
		},
		{
			name:    "origin with a path is rejected",
			mutate:  func(c *Config) { c.CORS.AllowedOrigins = []string{"http://localhost:5173/app"} },
			wantErr: "bare scheme://host",
		},
		{
			name:    "placeholder device key is rejected in production",
			mutate:  func(c *Config) { c.Secrets.DeviceKey = placeholderDeviceKey },
			wantErr: "secrets.device_key",
		},
		{
			name:    "empty device key is rejected in production",
			mutate:  func(c *Config) { c.Secrets.DeviceKey = "" },
			wantErr: "secrets.device_key",
		},
		{
			name: "placeholder device key is tolerated in development",
			mutate: func(c *Config) {
				c.Environment = EnvDevelopment
				c.Secrets.DeviceKey = placeholderDeviceKey
			},
		},
		{
			name:    "password minimum below the policy floor is rejected",
			mutate:  func(c *Config) { c.Auth.PasswordMinLength = 8 },
			wantErr: "password_min_length",
		},
		{
			name:    "password maximum above 256 is rejected",
			mutate:  func(c *Config) { c.Auth.PasswordMaxLength = 4096 },
			wantErr: "password_max_length",
		},
		{
			name:    "idle timeout exceeding the absolute timeout is rejected",
			mutate:  func(c *Config) { c.Auth.SessionIdleMinutes = 60 * 24 },
			wantErr: "must not exceed",
		},
		{
			name:    "unknown environment is rejected",
			mutate:  func(c *Config) { c.Environment = "staging" },
			wantErr: "environment must be",
		},
		{
			name:    "out-of-range port is rejected",
			mutate:  func(c *Config) { c.Server.Port = 70000 },
			wantErr: "server.port",
		},
		{
			name:    "an ids lookback shorter than the poll interval is rejected",
			mutate:  func(c *Config) { c.IDS.LookbackSeconds = 10; c.IDS.PollSeconds = 15 },
			wantErr: "must exceed",
		},
		{
			name:    "an unknown auto-quarantine severity is rejected",
			mutate:  func(c *Config) { c.IDS.QuarantineAtOr = "urgent" },
			wantErr: "auto_quarantine_severity",
		},
		{
			name:    "an unknown cve source is rejected",
			mutate:  func(c *Config) { c.CVE.Source = "circl" },
			wantErr: "cve.source",
		},
		{
			name:    "a plaintext cve endpoint is rejected",
			mutate:  func(c *Config) { c.CVE.NVDBaseURL = "http://services.nvd.nist.gov/rest/json/cves/2.0" },
			wantErr: "cve.nvd_base_url",
		},
		{
			name: "the endpoint is not checked when no catalogue is configured",
			mutate: func(c *Config) {
				c.CVE.Enabled = false
				c.CVE.NVDBaseURL = ""
			},
		},
		{
			name:    "a page size beyond the catalogue's own limit is rejected",
			mutate:  func(c *Config) { c.CVE.MaxResultsPerDevice = 5000 },
			wantErr: "max_results_per_device",
		},
		{
			name:   "refresh_hours 0 disables the sweep without failing validation",
			mutate: func(c *Config) { c.CVE.RefreshHours = 0 },
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := valid()
			if tc.mutate != nil {
				tc.mutate(cfg)
			}
			err := cfg.Validate()
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("expected config to validate, got: %v", err)
			case tc.wantErr != "" && err == nil:
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			case tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr):
				t.Fatalf("expected error containing %q, got: %v", tc.wantErr, err)
			}
		})
	}
}

// The pragmas are load-bearing: without foreign_keys(1) every ON DELETE CASCADE in the models
// silently does nothing.
func TestDSNCarriesRequiredPragmas(t *testing.T) {
	dsn := DBConfig{Path: "securityhub.db"}.DSN()
	for _, want := range []string{
		"file:securityhub.db",
		"_pragma=foreign_keys(1)",
		"_pragma=journal_mode(WAL)",
		"_pragma=busy_timeout(5000)",
		"_pragma=synchronous(NORMAL)",
	} {
		if !strings.Contains(dsn, want) {
			t.Errorf("DSN missing %q\ngot: %s", want, dsn)
		}
	}
}

func TestLoadAppliesDefaultsWithoutAConfigFile(t *testing.T) {
	cfg, err := Load(t.TempDir())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Environment != EnvDevelopment {
		t.Errorf("environment = %q, want %q", cfg.Environment, EnvDevelopment)
	}
	if cfg.Auth.SessionIdleMinutes != 30 || cfg.Auth.SessionAbsoluteHours != 12 {
		t.Errorf("session timeouts = %dm/%dh, want 30m/12h",
			cfg.Auth.SessionIdleMinutes, cfg.Auth.SessionAbsoluteHours)
	}
	if cfg.Audit.RetentionDays != 365 {
		t.Errorf("audit retention = %d, want 365", cfg.Audit.RetentionDays)
	}
}

func TestLoadReadsConfigYAMLFromRepoRoot(t *testing.T) {
	cfg, err := Load("../..")
	if err != nil {
		t.Fatalf("the committed config.yaml must load and validate: %v", err)
	}
	if len(cfg.CORS.AllowedOrigins) == 0 {
		t.Error("config.yaml declares no CORS origins")
	}
}
