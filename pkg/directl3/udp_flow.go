package directl3

import (
	"encoding/binary"
	"time"
)

// Access is serialized by the same lock as the route commit.
type udpKey struct {
	a, b   uint32
	ap, bp uint16
	proto  uint8
}
type udpEntry struct {
	key    udpKey
	laneID int
	seen   time.Time
}
type udpFlowTable [256][4]udpEntry

type datagramRoutes struct {
	udp       udpFlowTable
	fragments *udpFlowTable
}

// Reuse the bounded cache implementation, but keep directional IP IDs
// separate from UDP five-tuples. A newly joined Bulk must not split a datagram.
func (r *datagramRoutes) fragment(m PacketMeta, now time.Time, v RouteView) *laneSlot {
	if r.fragments == nil {
		r.fragments = new(udpFlowTable)
	}
	key := udpKey{a: binary.BigEndian.Uint32(m.SrcIP[:]), b: binary.BigEndian.Uint32(m.DstIP[:]), proto: m.Proto, ap: m.Identification}
	return r.fragments.bindKey(key, m.FlowHash, now, v, nil)
}

func (m PacketMeta) ordinaryUDP() bool {
	return m.Version == 4 && !m.Fragmented && m.Proto == ProtoUDP && m.PayloadOff != 0 && m.SrcPort != 53 && m.DstPort != 53
}
func (m PacketMeta) udpKey() udpKey {
	k := udpKey{binary.BigEndian.Uint32(m.SrcIP[:]), binary.BigEndian.Uint32(m.DstIP[:]), m.SrcPort, m.DstPort, m.Proto}
	if k.a > k.b || (k.a == k.b && k.ap > k.bp) {
		k.a, k.b = k.b, k.a
		k.ap, k.bp = k.bp, k.ap
	}
	return k
}
func (t *udpFlowTable) bind(m PacketMeta, now time.Time, v RouteView, source *laneSlot) *laneSlot {
	return t.bindKey(m.udpKey(), m.SymFlowHash, now, v, source)
}
func (t *udpFlowTable) bindKey(key udpKey, hash uint32, now time.Time, v RouteView, source *laneSlot) *laneSlot {
	set := &t[byte(hash)]
	victim := &set[0]
	for i := range set {
		e := &set[i]
		if now.Sub(e.seen) >= 60*time.Second {
			*e = udpEntry{}
		}
		if !e.seen.IsZero() && e.key == key {
			if slot := v.lane(e.laneID); slot != nil {
				e.seen = now
				return slot
			}
			victim = e
			break
		}
		if e.seen.Before(victim.seen) {
			victim = e
		}
	}
	if source == nil {
		source = v.bulk(hash)
	}
	if source != nil {
		*victim = udpEntry{key, source.id, now}
	}
	return source
}
