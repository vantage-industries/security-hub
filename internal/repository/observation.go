package repository

import (
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"security-hub/internal/models"
)

func CreateDevice(db *gorm.DB, device *models.Device) error {
	return translate(db.Omit(clause.Associations).Create(device).Error)
}

func GetDeviceByPSKID(db *gorm.DB, pskID string) (models.Device, error) {
	var device models.Device
	err := db.Where("psk_id = ?", pskID).First(&device).Error
	return device, translate(err)
}

func FindDeviceMAC(db *gorm.DB, mac string) (models.DeviceMAC, error) {
	var row models.DeviceMAC
	err := db.Where("mac = ?", mac).First(&row).Error
	return row, translate(err)
}

func CreateDeviceMAC(db *gorm.DB, row *models.DeviceMAC) error {
	return translate(db.Create(row).Error)
}

func MoveDeviceMAC(db *gorm.DB, id uint, deviceID string, at time.Time) error {
	return translate(db.Model(&models.DeviceMAC{}).Where("id = ?", id).
		Updates(map[string]any{"device_id": deviceID, "last_seen": at}).Error)
}

func TouchDeviceMAC(db *gorm.DB, id uint, at time.Time) error {
	return translate(db.Model(&models.DeviceMAC{}).Where("id = ?", id).
		Update("last_seen", at).Error)
}

func FillDeviceMACVendor(db *gorm.DB, id uint, vendor string) error {
	return translate(db.Model(&models.DeviceMAC{}).
		Where("id = ? AND (oui_vendor = '' OR oui_vendor IS NULL)", id).
		Update("oui_vendor", vendor).Error)
}

func TouchDeviceLastSeen(db *gorm.DB, deviceID string, at time.Time) error {
	return translate(db.Model(&models.Device{}).
		Where("id = ? AND (last_seen IS NULL OR last_seen < ?)", deviceID, at).
		Update("last_seen", at).Error)
}

func SetDeviceVendor(db *gorm.DB, deviceID, vendor string) error {
	return translate(db.Model(&models.Device{}).
		Where("id = ? AND (vendor_name = '' OR vendor_name IS NULL)", deviceID).
		Update("vendor_name", vendor).Error)
}

func OpenDeviceSession(db *gorm.DB, deviceID, mac string) (models.DeviceSession, error) {
	var session models.DeviceSession
	err := db.Where("device_id = ? AND mac = ? AND disconnected_at IS NULL", deviceID, mac).
		Order("connected_at DESC").First(&session).Error
	return session, translate(err)
}

func CreateDeviceSession(db *gorm.DB, session *models.DeviceSession) error {
	return translate(db.Create(session).Error)
}

func ListOpenSessions(db *gorm.DB) ([]models.DeviceSession, error) {
	var sessions []models.DeviceSession
	err := db.Where("disconnected_at IS NULL").Find(&sessions).Error
	return sessions, translate(err)
}

func CloseDeviceSession(db *gorm.DB, id uint, at time.Time) error {
	return translate(db.Model(&models.DeviceSession{}).
		Where("id = ? AND disconnected_at IS NULL", id).
		Update("disconnected_at", at).Error)
}

func RefreshLease(db *gorm.DB, id uint, mac string, ends *time.Time) error {
	updates := map[string]any{"lease_end": ends}
	if mac != "" {
		updates["mac"] = mac
	}
	return translate(db.Model(&models.IPLease{}).Where("id = ?", id).Updates(updates).Error)
}

func DevicesByCurrentLeaseIP(db *gorm.DB, ips []string) (map[string]string, error) {
	wanted := make(map[string]bool, len(ips))
	unique := make([]string, 0, len(ips))
	for _, ip := range ips {
		if ip == "" || wanted[ip] {
			continue
		}
		wanted[ip] = true
		unique = append(unique, ip)
	}
	if len(unique) == 0 {
		return nil, nil
	}

	var leases []models.IPLease
	if err := db.Scopes(CurrentLease).Where("ip_address IN ?", unique).Find(&leases).Error; err != nil {
		return nil, translate(err)
	}

	out := make(map[string]string, len(leases))
	for _, l := range leases {
		out[l.IPAddress] = l.DeviceID
	}
	return out, nil
}

func DeviceForMAC(db *gorm.DB, mac string) (models.Device, error) {
	var device models.Device
	err := db.Joins("JOIN device_macs ON device_macs.device_id = devices.id").
		Where("device_macs.mac = ?", mac).
		First(&device).Error
	return device, translate(err)
}
