package linux

import (
	"fmt"
	"strconv"
	"strings"
)

const (
	CapKill     = 5  // signalling a process owned by another user — dnsmasq runs as nobody
	CapNetAdmin = 12 // firewall, ipset, interface administration (Steps 6+)
	CapNetRaw   = 13 // raw sockets, if a probe ever needs one
	CapSysBoot  = 22 // reboot(2) — POST /system/reboot and factory reset
)

var CapabilityNames = map[uint]string{
	CapKill:     "kill",
	CapNetAdmin: "net_admin",
	CapNetRaw:   "net_raw",
	CapSysBoot:  "sys_boot",
}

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

func HasCapability(mask uint64, bit uint) bool {
	if bit > 63 {
		return false
	}
	return mask&(1<<bit) != 0
}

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
