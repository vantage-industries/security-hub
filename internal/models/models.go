package models

func All() []any {
	return []any{
		// Policy and network topology first: everything else references them.
		&PolicyProfile{},
		&PolicyRule{},
		&VLAN{},

		// Devices and their per-device children.
		&Device{},
		&DeviceMAC{},
		&IPLease{},
		&DeviceSession{},
		&DeviceFingerprint{},
		&DevicePSK{},

		// Enforcement.
		&FirewallRule{},
		&FirewallGeneration{},
		&FirewallState{},

		// Detection and observation.
		&Alert{},
		&DNSDomain{},
		&OUIVendor{},

		&CVEFinding{},
		&CVEScan{},

		// Appliance configuration.
		&WiFiSettings{},

		// Identity and access.
		&User{},
		&RecoveryCode{},
		&TOTPUsage{},
		&SetupToken{},
		&Session{},
		&AuditLog{},
	}
}
