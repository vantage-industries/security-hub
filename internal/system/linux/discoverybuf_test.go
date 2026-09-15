package linux

import (
	"testing"
	"time"

	"security-hub/internal/system"
)

func TestDiscoveryBufferDropsTheSameAnnouncementSeenOnTwoSockets(t *testing.T) {
	b := newDiscoveryBuffer()
	at := time.Date(2026, 9, 15, 12, 0, 0, 0, time.UTC)
	p := system.DiscoveryPacket{At: at, Protocol: "mdns", SrcIP: "192.168.30.21", Payload: []byte{1, 2, 3}}

	b.add(p)
	b.add(p)
	later := p
	later.At = at.Add(5 * time.Second)
	b.add(later)

	if got := b.since(time.Time{}, 0); len(got) != 2 {
		t.Errorf("buffered %d packets, want the duplicate dropped and the later repeat kept", len(got))
	}
}

func TestDiscoveryBufferIsBounded(t *testing.T) {
	b := newDiscoveryBuffer()
	at := time.Date(2026, 9, 15, 12, 0, 0, 0, time.UTC)
	for i := 0; i < discoveryBufferSize+10; i++ {
		b.add(system.DiscoveryPacket{At: at.Add(time.Duration(i) * time.Second), Protocol: "ssdp",
			SrcIP: "192.168.30.21", Payload: []byte{byte(i), byte(i >> 8)}})
	}
	if got := b.since(time.Time{}, 0); len(got) != discoveryBufferSize {
		t.Errorf("buffer holds %d packets, want %d", len(got), discoveryBufferSize)
	}
}
