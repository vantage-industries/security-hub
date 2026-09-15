//go:build linux

package linux

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"gorm.io/gorm"

	"security-hub/internal/database"
	"security-hub/internal/models"
	"security-hub/internal/system"
)

const discoveryMaxPayload = 9000

var discoveryGroups = []struct {
	protocol string
	addr     *net.UDPAddr
}{
	{"mdns", &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}},
	{"ssdp", &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 1900}},
}

type Discovery struct {
	db  *gorm.DB
	buf *discoveryBuffer

	mu        sync.Mutex
	listening map[string]bool
	failed    map[string]bool
}

func NewDiscovery(db *gorm.DB) *Discovery {
	return &Discovery{db: db, buf: newDiscoveryBuffer(), listening: map[string]bool{}, failed: map[string]bool{}}
}

var _ system.DiscoveryListener = (*Discovery)(nil)

func (d *Discovery) RecentAnnouncements(ctx context.Context, since time.Time, limit int) ([]system.DiscoveryPacket, error) {
	if err := d.ensureListeners(ctx); err != nil {
		return d.buf.since(since, limit), err
	}
	return d.buf.since(since, limit), nil
}

func (d *Discovery) ensureListeners(ctx context.Context) error {
	var vlans []models.VLAN
	if err := database.FromContext(ctx, d.db).WithContext(ctx).
		Where("is_deployed = ? AND interface_name <> ''", true).Find(&vlans).Error; err != nil {
		return fmt.Errorf("load segment interfaces: %w", err)
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	var problems []error
	for _, vlan := range vlans {
		ifi, err := net.InterfaceByName(vlan.InterfaceName)
		if err != nil {
			continue
		}
		for _, group := range discoveryGroups {
			key := vlan.InterfaceName + "/" + group.protocol
			if d.listening[key] {
				continue
			}
			conn, err := net.ListenMulticastUDP("udp4", ifi, group.addr)
			if err != nil {
				if !d.failed[key] {
					d.failed[key] = true
					problems = append(problems, fmt.Errorf("listen for %s on %s: %w", group.protocol, vlan.InterfaceName, err))
				}
				continue
			}
			delete(d.failed, key)
			d.listening[key] = true
			slog.InfoContext(ctx, "discovery: listening", "protocol", group.protocol, "interface", vlan.InterfaceName)
			go d.read(key, group.protocol, conn)
		}
	}
	return errors.Join(problems...)
}

func (d *Discovery) read(key, protocol string, conn *net.UDPConn) {
	defer func() {
		_ = conn.Close()
		d.mu.Lock()
		delete(d.listening, key)
		d.mu.Unlock()
	}()

	buf := make([]byte, discoveryMaxPayload)
	for {
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			slog.Warn("discovery: listener stopped; it restarts on the next pass", "listener", key, "error", err)
			return
		}
		if n == 0 || src == nil || src.IP.To4() == nil {
			continue
		}
		d.buf.add(system.DiscoveryPacket{
			At: time.Now().UTC(), Protocol: protocol, SrcIP: src.IP.String(),
			Payload: append([]byte(nil), buf[:n]...),
		})
	}
}
