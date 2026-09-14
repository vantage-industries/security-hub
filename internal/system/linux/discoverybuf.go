package linux

import (
	"hash/fnv"
	"sync"
	"time"

	"security-hub/internal/system"
)

const (
	discoveryBufferSize = 4096
	discoveryDedupe     = 2 * time.Second
)

type discoveryBuffer struct {
	mu      sync.Mutex
	packets []system.DiscoveryPacket
	recent  map[uint64]time.Time
}

func newDiscoveryBuffer() *discoveryBuffer {
	return &discoveryBuffer{recent: map[uint64]time.Time{}}
}

func (b *discoveryBuffer) add(p system.DiscoveryPacket) {
	h := fnv.New64a()
	h.Write([]byte(p.Protocol))
	h.Write([]byte(p.SrcIP))
	h.Write(p.Payload)
	key := h.Sum64()

	b.mu.Lock()
	defer b.mu.Unlock()
	if last, ok := b.recent[key]; ok && p.At.Sub(last) < discoveryDedupe {
		return
	}
	b.recent[key] = p.At
	if len(b.recent) > discoveryBufferSize {
		for k, at := range b.recent {
			if p.At.Sub(at) >= discoveryDedupe {
				delete(b.recent, k)
			}
		}
	}

	b.packets = append(b.packets, p)
	if over := len(b.packets) - discoveryBufferSize; over > 0 {
		b.packets = append(b.packets[:0:0], b.packets[over:]...)
	}
}

func (b *discoveryBuffer) since(since time.Time, limit int) []system.DiscoveryPacket {
	b.mu.Lock()
	defer b.mu.Unlock()
	return system.FilterDiscoveryPackets(b.packets, since, limit)
}
