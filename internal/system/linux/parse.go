// Package linux holds the real VantageOS implementations of the internal/system interfaces.
//
// Files that touch the OS carry //go:build linux; this file is deliberately untagged so the
// pure parsing logic compiles — and its tests run — on the macOS development host. Nothing in
// an untagged file may open a file, exec a binary or read /proc; it parses strings handed in.
package linux

import (
	"fmt"
	"strconv"
	"strings"
)

// Capability bit numbers from include/uapi/linux/capability.h. Only the ones the appliance
// actually cares about are declared; add to this list when a new step needs a new grant.
const (
	CapNetAdmin = 12 // firewall, ipset, interface administration (Steps 6+)
	CapNetRaw   = 13 // raw sockets, if a probe ever needs one
	CapSysBoot  = 22 // reboot(2) — POST /system/reboot and factory reset
)

// CapabilityNames maps the bits above to the lowercase names used in preflight check names.
var CapabilityNames = map[uint]string{
	CapNetAdmin: "net_admin",
	CapNetRaw:   "net_raw",
	CapSysBoot:  "sys_boot",
}

// ParseCapEff extracts the effective capability mask from the full text of /proc/self/status.
// The line looks like "CapEff:\t0000003fffffffff".
func ParseCapEff(procStatus string) (uint64, error) {
	for _, line := range strings.Split(procStatus, "\n") {
		rest, ok := strings.CutPrefix(line, "CapEff:")
		if !ok {
			continue
		}
		mask, err := strconv.ParseUint(strings.TrimSpace(rest), 16, 64)
		if err != nil {
			return 0, fmt.Errorf("parse CapEff %q: %w", strings.TrimSpace(rest), err)
		}
		return mask, nil
	}
	return 0, fmt.Errorf("no CapEff line in process status")
}

// HasCapability reports whether bit is set in the effective mask.
func HasCapability(mask uint64, bit uint) bool {
	if bit > 63 {
		return false
	}
	return mask&(1<<bit) != 0
}

// ParseModules extracts the loaded module names from the full text of /proc/modules. Each line
// starts with the module name followed by size, refcount and dependents.
func ParseModules(procModules string) map[string]bool {
	loaded := make(map[string]bool)
	for _, line := range strings.Split(procModules, "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 {
			loaded[fields[0]] = true
		}
	}
	return loaded
}

// ParseUptime extracts the system uptime from /proc/uptime ("53064.20 208079.53" — uptime and
// aggregate idle time, both in seconds).
func ParseUptime(procUptime string) (float64, error) {
	fields := strings.Fields(procUptime)
	if len(fields) == 0 {
		return 0, fmt.Errorf("empty uptime")
	}
	seconds, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || seconds < 0 {
		return 0, fmt.Errorf("parse uptime %q: %v", fields[0], err)
	}
	return seconds, nil
}

// ParseLoadAvg extracts the 1-minute load average, the first field of /proc/loadavg
// ("0.12 0.18 0.22 1/223 4142").
func ParseLoadAvg(procLoadAvg string) (float64, error) {
	fields := strings.Fields(procLoadAvg)
	if len(fields) == 0 {
		return 0, fmt.Errorf("empty loadavg")
	}
	load, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0, fmt.Errorf("parse loadavg %q: %w", fields[0], err)
	}
	return load, nil
}

// ParseMemInfo extracts total and available memory in bytes from the full text of
// /proc/meminfo. "Available" prefers MemAvailable — the kernel's estimate of what a workload
// could actually allocate — over MemFree, which undercounts by everything sitting in
// reclaimable caches.
func ParseMemInfo(procMemInfo string) (total, available uint64, err error) {
	values := make(map[string]uint64, 3)
	for _, line := range strings.Split(procMemInfo, "\n") {
		key, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch key {
		case "MemTotal", "MemAvailable", "MemFree":
			fields := strings.Fields(rest) // "  1893980 kB"
			if len(fields) == 0 {
				continue
			}
			kb, parseErr := strconv.ParseUint(fields[0], 10, 64)
			if parseErr != nil {
				continue
			}
			values[key] = kb * 1024
		}
	}

	total, ok := values["MemTotal"]
	if !ok {
		return 0, 0, fmt.Errorf("no MemTotal line in meminfo")
	}
	if avail, ok := values["MemAvailable"]; ok {
		return total, avail, nil
	}
	return total, values["MemFree"], nil
}
