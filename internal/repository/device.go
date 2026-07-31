package repository

import (
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"security-hub/internal/models"
)

// DeviceFilter narrows GET /devices to CLAUDE.md 8's query parameters
// (?vlan=&classification=&active=&search=). A nil field means "don't filter on this".
type DeviceFilter struct {
	VLANID         *uint
	Classification *models.Classification
	Active         *bool
	Search         string // matches DisplayName, VendorName or ModelName
}

func (f DeviceFilter) apply(db *gorm.DB) *gorm.DB {
	if f.VLANID != nil {
		db = db.Where("vlan_id = ?", *f.VLANID)
	}
	if f.Classification != nil {
		db = db.Where("classification = ?", *f.Classification)
	}
	if f.Active != nil {
		db = db.Where("is_active = ?", *f.Active)
	}
	if f.Search != "" {
		like := "%" + f.Search + "%"
		db = db.Where("display_name LIKE ? OR vendor_name LIKE ? OR model_name LIKE ?", like, like, like)
	}
	return db
}

// ListDevices returns the page of devices matching filter plus the unpaginated total the §8
// envelope needs, so total is counted before limit/offset are applied.
func ListDevices(db *gorm.DB, filter DeviceFilter, limit, offset int) ([]models.Device, int64, error) {
	total, err := Count(db, &models.Device{}, filter.apply)
	if err != nil {
		return nil, 0, err
	}

	var items []models.Device
	q := db.Scopes(filter.apply).Preload("VLAN").Preload("MACs").Order("first_seen DESC")
	if err := Paginate(q, limit, offset).Find(&items).Error; err != nil {
		return nil, 0, translate(err)
	}
	return items, total, nil
}

// GetDevice loads one device with the relations the device-detail view needs. MACs is preloaded
// here (not in a loop) because a randomising client can carry several rows (CLAUDE.md 1).
func GetDevice(db *gorm.DB, id string) (models.Device, error) {
	var d models.Device
	err := db.Preload("VLAN").Preload("MACs").First(&d, "id = ?", id).Error
	return d, translate(err)
}

// UpdateDevice persists a device the caller already loaded and mutated (PATCH /devices/:id
// touches only DisplayName and Notes, but Save covers any future field without a repository
// change).
//
// Associations are omitted deliberately. GetDevice preloads VLAN, and a plain Save would write
// vlan_id back from that loaded struct — so updating a display name on a device fetched before a
// reclassification would silently revert it to its old segment. The association is a read
// projection here; devices.vlan_id is owned by SetClassification alone.
func UpdateDevice(db *gorm.DB, device *models.Device) error {
	return translate(db.Omit(clause.Associations).Save(device).Error)
}

// SetClassification updates the fields CLAUDE.md 8's reclassification flow owns on the device
// row. It is one call among several the service composes inside one transaction — device, lease,
// firewall rules, audit — so it takes whatever handle the caller passes and never opens its own.
func SetClassification(db *gorm.DB, deviceID string, vlanID uint, class models.Classification, by models.ClassifiedBy, at time.Time) error {
	res := db.Model(&models.Device{}).Where("id = ?", deviceID).Updates(map[string]any{
		"vlan_id":        vlanID,
		"classification": class,
		"classified_by":  by,
		"classified_at":  at,
	})
	if res.Error != nil {
		return translate(res.Error)
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

// SetOnboardingState records the onboarding decision (DECISIONS.md A22). Without this a rejected
// device would reappear in PendingOnboarding forever, since IsActive is reserved for the history
// view and nothing else marks the outcome.
func SetOnboardingState(db *gorm.DB, deviceID string, state models.OnboardingState) error {
	res := db.Model(&models.Device{}).Where("id = ?", deviceID).Update("onboarding_state", state)
	if res.Error != nil {
		return translate(res.Error)
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

// SoftDelete removes a device the way DELETE /devices/:id must (DECISIONS.md A8/A9). Four things
// have to happen beyond the soft delete itself, because CASCADE on Device's associations is inert
// here — it only fires on a hard DELETE, and this is an UPDATE of deleted_at:
//
//   - IPLease.IsCurrent is cleared, or the device would still appear to hold an active lease.
//   - Open DeviceSession rows are closed, or the device would look permanently connected.
//   - Device-scoped FirewallRule rows are disabled (delegated to firewall.go, which owns that
//     table's access), or stale rules would keep being rendered into nftables.
//   - DeviceMAC rows are hard-deleted, not soft-deleted. Their unique index on MAC survives a
//     soft delete, so a tombstone would permanently block re-onboarding the same hardware.
//
// The caller supplies the transaction handle; this function does not open one itself (CLAUDE.md
// 8, DECISIONS.md A38).
func SoftDelete(db *gorm.DB, deviceID string) error {
	now := time.Now().UTC()

	if err := db.Model(&models.IPLease{}).
		Where("device_id = ?", deviceID).
		Scopes(CurrentLease).
		Update("is_current", false).Error; err != nil {
		return translate(err)
	}

	if err := db.Model(&models.DeviceSession{}).
		Where("device_id = ? AND disconnected_at IS NULL", deviceID).
		Update("disconnected_at", now).Error; err != nil {
		return translate(err)
	}

	if err := DisableDeviceRules(db, deviceID); err != nil {
		return err
	}

	if err := db.Where("device_id = ?", deviceID).Delete(&models.DeviceMAC{}).Error; err != nil {
		return translate(err)
	}

	res := db.Where("id = ?", deviceID).Delete(&models.Device{})
	if res.Error != nil {
		return translate(res.Error)
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

// ListPendingOnboarding backs GET /onboarding/pending. Oldest first: a device that has been
// waiting longest should surface first in the review queue.
func ListPendingOnboarding(db *gorm.DB, limit, offset int) ([]models.Device, int64, error) {
	total, err := Count(db, &models.Device{}, PendingOnboarding)
	if err != nil {
		return nil, 0, err
	}
	var items []models.Device
	q := db.Scopes(PendingOnboarding).Preload("VLAN").Order("first_seen ASC")
	if err := Paginate(q, limit, offset).Find(&items).Error; err != nil {
		return nil, 0, translate(err)
	}
	return items, total, nil
}

// ListQuarantine backs GET /quarantine — everything in VLAN 5 regardless of why it is there,
// deliberately disjoint from PendingOnboarding's stricter definition (DECISIONS.md A22).
func ListQuarantine(db *gorm.DB, limit, offset int) ([]models.Device, int64, error) {
	total, err := Count(db, &models.Device{}, InQuarantine)
	if err != nil {
		return nil, 0, err
	}
	var items []models.Device
	q := db.Scopes(InQuarantine).Preload("VLAN").Order("first_seen DESC")
	if err := Paginate(q, limit, offset).Find(&items).Error; err != nil {
		return nil, 0, translate(err)
	}
	return items, total, nil
}

// ListDeviceSessions backs GET /devices/:id/sessions, most recent association first.
func ListDeviceSessions(db *gorm.DB, deviceID string, limit, offset int) ([]models.DeviceSession, int64, error) {
	scope := func(db *gorm.DB) *gorm.DB { return db.Where("device_id = ?", deviceID) }
	total, err := Count(db, &models.DeviceSession{}, scope)
	if err != nil {
		return nil, 0, err
	}
	var items []models.DeviceSession
	q := db.Scopes(scope).Order("connected_at DESC")
	if err := Paginate(q, limit, offset).Find(&items).Error; err != nil {
		return nil, 0, translate(err)
	}
	return items, total, nil
}

// ListDeviceLeases backs GET /devices/:id/leases, most recent first.
func ListDeviceLeases(db *gorm.DB, deviceID string, limit, offset int) ([]models.IPLease, int64, error) {
	scope := func(db *gorm.DB) *gorm.DB { return db.Where("device_id = ?", deviceID) }
	total, err := Count(db, &models.IPLease{}, scope)
	if err != nil {
		return nil, 0, err
	}
	var items []models.IPLease
	q := db.Scopes(scope).Order("lease_start DESC")
	if err := Paginate(q, limit, offset).Find(&items).Error; err != nil {
		return nil, 0, translate(err)
	}
	return items, total, nil
}

// ListDeviceFingerprints backs GET /devices/:id/fingerprints, most recent observation first.
func ListDeviceFingerprints(db *gorm.DB, deviceID string, limit, offset int) ([]models.DeviceFingerprint, int64, error) {
	scope := func(db *gorm.DB) *gorm.DB { return db.Where("device_id = ?", deviceID) }
	total, err := Count(db, &models.DeviceFingerprint{}, scope)
	if err != nil {
		return nil, 0, err
	}
	var items []models.DeviceFingerprint
	q := db.Scopes(scope).Order("observed_at DESC")
	if err := Paginate(q, limit, offset).Find(&items).Error; err != nil {
		return nil, 0, translate(err)
	}
	return items, total, nil
}

// CloseCurrentLease clears IsCurrent on a device's active lease. The reclassification flow
// (CLAUDE.md 8) calls this before CreateLease so at most one lease is ever current per device —
// the invariant every CurrentLease caller assumes.
func CloseCurrentLease(db *gorm.DB, deviceID string) error {
	return translate(db.Model(&models.IPLease{}).
		Where("device_id = ?", deviceID).
		Scopes(CurrentLease).
		Update("is_current", false).Error)
}

// CreateLease opens a new lease, e.g. the one the reclassification flow creates in the target
// VLAN after CloseCurrentLease.
func CreateLease(db *gorm.DB, lease *models.IPLease) error {
	return translate(db.Create(lease).Error)
}

// GetCurrentDeviceLease resolves the lease a device is using right now. The internet-window grant
// (DECISIONS.md A20) needs the current IP to install the ipset entry against, and returns
// ErrNotFound — the service turns that into 409 no_active_lease — when there is none.
func GetCurrentDeviceLease(db *gorm.DB, deviceID string) (models.IPLease, error) {
	var lease models.IPLease
	err := db.Where("device_id = ?", deviceID).Scopes(CurrentLease).First(&lease).Error
	return lease, translate(err)
}

// CurrentLeaseIPsInVLAN returns the addresses currently held in one VLAN, so the reclassification
// flow can pick a free one deterministically instead of guessing and colliding.
//
// Only current leases count: a closed lease's address is free for reuse, which is exactly what
// happens when a device is moved out of a segment.
func CurrentLeaseIPsInVLAN(db *gorm.DB, vid uint) ([]string, error) {
	var ips []string
	err := db.Model(&models.IPLease{}).
		Where("vlan_id = ?", vid).
		Scopes(CurrentLease).
		Pluck("ip_address", &ips).Error
	return ips, translate(err)
}

// CreateDevicePSK records a newly issued PSK (DECISIONS.md A10). The secret itself is never
// passed in — GeneratePSK returns it to the handler exactly once and nothing here ever sees it.
func CreateDevicePSK(db *gorm.DB, psk *models.DevicePSK) error {
	return translate(db.Create(psk).Error)
}

// GetActiveDevicePSK returns a device's current PSK record, if it has one.
func GetActiveDevicePSK(db *gorm.DB, deviceID string) (models.DevicePSK, error) {
	var psk models.DevicePSK
	err := db.Where("device_id = ? AND status = ?", deviceID, models.PSKActive).First(&psk).Error
	return psk, translate(err)
}

// RevokeDevicePSK closes out a PSK history row on rotation or revocation. It matches on the
// PSKID business key and the active status, so revoking an already-revoked or nonexistent PSK is
// reported as ErrNotFound rather than silently succeeding.
func RevokeDevicePSK(db *gorm.DB, pskID, reason string, at time.Time) error {
	res := db.Model(&models.DevicePSK{}).
		Where("psk_id = ? AND status = ?", pskID, models.PSKActive).
		Updates(map[string]any{
			"status":         models.PSKRevoked,
			"revoked_at":     at,
			"revoked_reason": reason,
		})
	if res.Error != nil {
		return translate(res.Error)
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

// SetDevicePSKID points Device.PSKID at a new (or, on revocation, nil) PSK identifier. PSKID is a
// pointer so a revoked device leaves NULL rather than "" — SQLite treats NULLs as distinct in a
// unique index, so any number of revoked devices coexist (DECISIONS.md A10).
func SetDevicePSKID(db *gorm.DB, deviceID string, pskID *string) error {
	res := db.Model(&models.Device{}).Where("id = ?", deviceID).Update("psk_id", pskID)
	if res.Error != nil {
		return translate(res.Error)
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

// SetStaticIP promotes a device's current lease to a DHCP reservation at the given address
// (PUT /devices/:id/static-ip).
func SetStaticIP(db *gorm.DB, deviceID, ip string) error {
	res := db.Model(&models.IPLease{}).
		Where("device_id = ?", deviceID).
		Scopes(CurrentLease).
		Updates(map[string]any{"is_static": true, "ip_address": ip})
	if res.Error != nil {
		return translate(res.Error)
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

// ClearStaticIP releases the DHCP reservation on a device's current lease
// (DELETE /devices/:id/static-ip), returning it to ordinary dynamic assignment.
func ClearStaticIP(db *gorm.DB, deviceID string) error {
	res := db.Model(&models.IPLease{}).
		Where("device_id = ?", deviceID).
		Scopes(CurrentLease).
		Update("is_static", false)
	if res.Error != nil {
		return translate(res.Error)
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}
