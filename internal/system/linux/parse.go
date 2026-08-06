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
