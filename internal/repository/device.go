package repository

import (
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"security-hub/internal/models"
)

type DeviceFilter struct {
	VLANID         *uint
	Classification *models.Classification
	Active         *bool
	Connected      *bool
	SeenSince      *time.Time
	Search         string // matches DisplayName, VendorName or ModelName
}

const openSessionExists = `EXISTS (SELECT 1 FROM device_sessions
	WHERE device_sessions.device_id = devices.id AND device_sessions.disconnected_at IS NULL)`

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
	if f.Connected != nil {
		if *f.Connected {
			db = db.Where(openSessionExists)
		} else {
			db = db.Where("NOT " + openSessionExists)
		}
	}
	if f.SeenSince != nil {
		db = db.Where("last_seen IS NOT NULL AND last_seen >= ?", *f.SeenSince)
	}
	if f.Search != "" {
		like := "%" + f.Search + "%"
		db = db.Where("display_name LIKE ? OR vendor_name LIKE ? OR model_name LIKE ?", like, like, like)
	}
	return db
}

func withDeviceRelations(db *gorm.DB) *gorm.DB {
	return db.Preload("VLAN").Preload("MACs").
		Preload("Leases", func(tx *gorm.DB) *gorm.DB {
			return tx.Scopes(CurrentLease).Order("lease_start DESC")
		}).
		Preload("Sessions", func(tx *gorm.DB) *gorm.DB {
			return tx.Where("disconnected_at IS NULL").Order("connected_at DESC")
		})
}

func ListDevices(db *gorm.DB, filter DeviceFilter, limit, offset int) ([]models.Device, int64, error) {
	total, err := Count(db, &models.Device{}, filter.apply)
	if err != nil {
		return nil, 0, err
	}

	var items []models.Device
	q := db.Scopes(filter.apply, withDeviceRelations).Order("first_seen DESC")
	if err := Paginate(q, limit, offset).Find(&items).Error; err != nil {
		return nil, 0, translate(err)
	}
	return items, total, nil
}

func GetDevice(db *gorm.DB, id string) (models.Device, error) {
	var d models.Device
	err := db.Scopes(withDeviceRelations).First(&d, "id = ?", id).Error
	return d, translate(err)
}

func UpdateDevice(db *gorm.DB, device *models.Device) error {
	return translate(db.Omit(clause.Associations).Save(device).Error)
}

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

	if err := db.Model(&models.Device{}).Where("id = ?", deviceID).
		Update("is_active", false).Error; err != nil {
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

func ListPendingOnboarding(db *gorm.DB, limit, offset int) ([]models.Device, int64, error) {
	total, err := Count(db, &models.Device{}, PendingOnboarding)
	if err != nil {
		return nil, 0, err
	}
	var items []models.Device
	q := db.Scopes(PendingOnboarding, withDeviceRelations).Order("first_seen ASC")
	if err := Paginate(q, limit, offset).Find(&items).Error; err != nil {
		return nil, 0, translate(err)
	}
	return items, total, nil
}

func ListQuarantine(db *gorm.DB, limit, offset int) ([]models.Device, int64, error) {
	total, err := Count(db, &models.Device{}, InQuarantine)
	if err != nil {
		return nil, 0, err
	}
	var items []models.Device
	q := db.Scopes(InQuarantine, withDeviceRelations).Order("first_seen DESC")
	if err := Paginate(q, limit, offset).Find(&items).Error; err != nil {
		return nil, 0, translate(err)
	}
	return items, total, nil
}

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

func CloseCurrentLease(db *gorm.DB, deviceID string) error {
	return translate(db.Model(&models.IPLease{}).
		Where("device_id = ?", deviceID).
		Scopes(CurrentLease).
		Update("is_current", false).Error)
}

func CreateLease(db *gorm.DB, lease *models.IPLease) error {
	return translate(db.Create(lease).Error)
}

func GetCurrentDeviceLease(db *gorm.DB, deviceID string) (models.IPLease, error) {
	var lease models.IPLease
	err := db.Where("device_id = ?", deviceID).Scopes(CurrentLease).First(&lease).Error
	return lease, translate(err)
}

func CurrentLeaseIPsInVLAN(db *gorm.DB, vid uint) ([]string, error) {
	var ips []string
	err := db.Model(&models.IPLease{}).
		Where("vlan_id = ?", vid).
		Scopes(CurrentLease).
		Pluck("ip_address", &ips).Error
	return ips, translate(err)
}

func CreateDevicePSK(db *gorm.DB, psk *models.DevicePSK) error {
	return translate(db.Create(psk).Error)
}

func GetActiveDevicePSK(db *gorm.DB, deviceID string) (models.DevicePSK, error) {
	var psk models.DevicePSK
	err := db.Where("device_id = ? AND status = ?", deviceID, models.PSKActive).First(&psk).Error
	return psk, translate(err)
}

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

type PendingSetupWindow struct {
	DeviceID  string
	IPAddress string
}

func DevicesAwaitingSetupWindow(db *gorm.DB) ([]PendingSetupWindow, error) {
	var out []PendingSetupWindow
	err := db.Model(&models.Device{}).
		Select("devices.id as device_id, leases.ip_address as ip_address").
		Joins("JOIN ip_leases leases ON leases.device_id = devices.id AND leases.is_current = 1").
		Where("devices.deleted_at IS NULL").
		Where("devices.setup_window_requested = ? AND devices.setup_window_armed_at IS NULL", true).
		Where("leases.ip_address <> ''").
		Order("devices.id asc").
		Scan(&out).Error
	return out, translate(err)
}

func MarkSetupWindowArmed(tx *gorm.DB, deviceID string, at time.Time) error {
	return translate(tx.Model(&models.Device{}).
		Where("id = ?", deviceID).
		Update("setup_window_armed_at", at).Error)
}

func RequestSetupWindow(tx *gorm.DB, deviceID string) error {
	return translate(tx.Model(&models.Device{}).
		Where("id = ?", deviceID).
		Updates(map[string]any{
			"setup_window_requested": true,
			"setup_window_armed_at":  nil,
		}).Error)
}
