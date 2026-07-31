package models

type Classification string

const (
	ClassQuarantine  Classification = "quarantine"
	ClassTrusted     Classification = "trusted"
	ClassGuest       Classification = "guest"
	ClassCloudNative Classification = "cloud_native"
	ClassCam         Classification = "cam"
	ClassIoT         Classification = "iot"
	ClassServices    Classification = "services"
)

func (c Classification) Valid() bool {
	switch c {
	case ClassQuarantine, ClassTrusted, ClassGuest, ClassCloudNative, ClassCam, ClassIoT, ClassServices:
		return true
	}
	return false
}

type ClassifiedBy string

const (
	ByUser            ClassifiedBy = "user"
	ByAutoFingerprint ClassifiedBy = "auto_fingerprint"
	ByIDSQuarantine   ClassifiedBy = "ids_quarantine"
)

func (c ClassifiedBy) Valid() bool {
	switch c {
	case ByUser, ByAutoFingerprint, ByIDSQuarantine:
		return true
	}
	return false
}

type RuleOrigin string

const (
	OriginProfile RuleOrigin = "profile"
	OriginUser    RuleOrigin = "user"
	OriginIDSAuto RuleOrigin = "ids_auto"
)

func (o RuleOrigin) Valid() bool {
	switch o {
	case OriginProfile, OriginUser, OriginIDSAuto:
		return true
	}
	return false
}

type RuleAction string

const (
	ActionAccept RuleAction = "accept"
	ActionDrop   RuleAction = "drop"
	ActionReject RuleAction = "reject"
)

func (a RuleAction) Valid() bool {
	switch a {
	case ActionAccept, ActionDrop, ActionReject:
		return true
	}
	return false
}

type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

func (s Severity) Valid() bool {
	switch s {
	case SeverityInfo, SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical:
		return true
	}
	return false
}

// RuleScope selects which foreign key a FirewallRule must populate. The invariant
// (scope=vlan implies VLANID != nil, scope=device implies DeviceID != nil) is enforced in the
// service layer for now; SQLite's limited ALTER TABLE support makes it awkward as a CHECK
// constraint today.
//
// TODO(migrations): promote the invariant to a CHECK constraint once versioned migrations land.
type RuleScope string

const (
	ScopeVLAN   RuleScope = "vlan"
	ScopeDevice RuleScope = "device"
)

func (s RuleScope) Valid() bool {
	switch s {
	case ScopeVLAN, ScopeDevice:
		return true
	}
	return false
}

// Direction is a firewall rule's traffic direction.
type Direction string

const (
	DirectionEgress    Direction = "egress"
	DirectionIngress   Direction = "ingress"
	DirectionInterVLAN Direction = "inter_vlan"
)

func (d Direction) Valid() bool {
	switch d {
	case DirectionEgress, DirectionIngress, DirectionInterVLAN:
		return true
	}
	return false
}

type OnboardingState string

const (
	OnboardingPending  OnboardingState = "pending"
	OnboardingApproved OnboardingState = "approved"
	OnboardingRejected OnboardingState = "rejected"
)

func (o OnboardingState) Valid() bool {
	switch o {
	case OnboardingPending, OnboardingApproved, OnboardingRejected:
		return true
	}
	return false
}

type PSKStatus string

const (
	PSKActive  PSKStatus = "active"
	PSKRevoked PSKStatus = "revoked"
)

func (p PSKStatus) Valid() bool {
	switch p {
	case PSKActive, PSKRevoked:
		return true
	}
	return false
}

const (
	VLANQuarantine  uint = 5
	VLANTrusted     uint = 10
	VLANGuest       uint = 20
	VLANCloudNative uint = 30
	VLANCam         uint = 40
	VLANIoT         uint = 50
	VLANServices    uint = 60
	VLANManagement  uint = 99 // reserved, not deployed
)

func ClassificationForVLAN(vid uint) (Classification, bool) {
	switch vid {
	case VLANQuarantine:
		return ClassQuarantine, true
	case VLANTrusted:
		return ClassTrusted, true
	case VLANGuest:
		return ClassGuest, true
	case VLANCloudNative:
		return ClassCloudNative, true
	case VLANCam:
		return ClassCam, true
	case VLANIoT:
		return ClassIoT, true
	case VLANServices:
		return ClassServices, true
	}
	return "", false
}
