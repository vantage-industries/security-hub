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

var severityRank = map[Severity]int{
	SeverityInfo: 0, SeverityLow: 1, SeverityMedium: 2, SeverityHigh: 3, SeverityCritical: 4,
}

func (s Severity) AtLeast(threshold Severity) bool {
	return severityRank[s] >= severityRank[threshold]
}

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

func VLANAssignable(vid uint) bool { return vid != VLANGuest }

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

const (
	FingerprintDHCPParamList   = "dhcp_opt55" // parameter request list
	FingerprintDHCPVendorClass = "dhcp_opt60" // vendor class identifier
)
