//go:build linux

package linux

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"time"

	"security-hub/internal/system"
	"security-hub/internal/system/runner"
)

type PreflightReporter struct {
	run   *runner.Exec
	paths Paths
}

func NewPreflightReporter(run *runner.Exec, paths Paths) *PreflightReporter {
	return &PreflightReporter{run: run, paths: paths}
}

var _ system.PreflightReporter = (*PreflightReporter)(nil)

func (p *PreflightReporter) Preflight(ctx context.Context) (system.PreflightReport, error) {
	statusText, statusErr := os.ReadFile("/proc/self/status")
	capMask, capErr := uint64(0), statusErr
	if statusErr == nil {
		capMask, capErr = ParseCapEff(string(statusText))
	}

	modulesText, _ := os.ReadFile("/proc/modules")
	modules := ParseModules(string(modulesText))

	pathExists := make(map[string]bool, 4)
	for _, path := range []string{
		p.paths.DnsmasqLeases, p.paths.SuricataEve, p.paths.HostapdControl, p.paths.DnsmasqLog,
		reservationDir(p.paths.DnsmasqReservations),
	} {
		if path == "" {
			continue
		}
		_, err := os.Stat(path)
		pathExists[path] = err == nil
	}

	checks := BuildPreflightChecks(
		p.run.Allowed(), p.run.Missing(), modules, capMask, capErr, p.paths, pathExists)
	checks = append(checks, BuildDaemonConfigChecks(
		readDeclared(hostapdConfigGlobs, "wpa_psk_file", '='),
		readDeclared(dnsmasqConfigGlobs, "dhcp-hostsfile", '='),
		p.paths,
	)...)
	checks = append(checks, BuildServersFileCheck(readDeclared(dnsmasqConfigGlobs, "servers-file", '='), p.paths))

	report := system.PreflightReport{Backend: "linux", Checks: checks}
	report.Finalize(time.Now().UTC())
	return report, nil
}

var (
	hostapdConfigGlobs = []string{"/etc/hostapd/*.conf"}
	dnsmasqConfigGlobs = []string{"/etc/dnsmasq.conf", "/etc/dnsmasq.d/*.conf"}
)

func readConfigs(globs []string) (map[string]string, error) {
	files := make(map[string]string)
	var firstErr error
	for _, glob := range globs {
		matches, err := filepath.Glob(glob)
		if err != nil {
			continue
		}
		for _, path := range matches {
			text, err := os.ReadFile(path)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			files[path] = string(text)
		}
	}
	return files, firstErr
}

func readDeclared(globs []string, key string, sep byte) string {
	var found string
	for _, glob := range globs {
		matches, err := filepath.Glob(glob)
		if err != nil {
			continue
		}
		sort.Strings(matches)
		for _, path := range matches {
			text, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			if v := DeclaredSetting(string(text), key, sep); v != "" {
				found = v
			}
		}
	}
	return found
}
