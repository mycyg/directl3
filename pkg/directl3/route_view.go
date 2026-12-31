package directl3

import (
	"slices"
	"time"
)

// PacketEpoch stays local to the sender.
type PacketEpoch struct {
	SessionID  uint64
	Generation uint32
	PathID     uint8
}
type RouteView struct {
	SessionID      uint64
	Generation     uint32
	PathID         uint8
	Express        *laneSlot
	Bulk, Eligible []*laneSlot
	PreferredBulk  []*laneSlot
}

func (v RouteView) epoch() PacketEpoch        { return PacketEpoch{v.SessionID, v.Generation, v.PathID} }
func (v RouteView) contains(s *laneSlot) bool { return slices.Contains(v.Eligible, s) }
func (v RouteView) lane(id int) *laneSlot {
	for _, s := range v.Eligible {
		if s.id == id {
			return s
		}
	}
	return nil
}
func (v RouteView) expressID(id int) bool    { return v.Express != nil && v.Express.id == id }
func legacyView(lanes []*laneSlot) RouteView { return buildView(lanes, nil, PacketEpoch{}) }

// BulkCandidates returns PreferredBulk (healthy, non-stalled same-path bulk
// lanes) when non-empty, falling back cleanly to Bulk so scheduling never
// starves when all bulk lanes are temporarily degraded or stalled.
func (v RouteView) BulkCandidates() []*laneSlot {
	if len(v.PreferredBulk) > 0 {
		return v.PreferredBulk
	}
	return v.Bulk
}

// WithBulkFilter returns a copy of v whose PreferredBulk is further filtered by
// an external stall predicate (e.g. TCP_INFO LaneMetrics.Stalled in Wave 2)
// while remaining strictly confined to v.Bulk (single active PathID/Generation).
func (v RouteView) WithBulkFilter(isStalled func(*laneSlot) bool) RouteView {
	if isStalled == nil || len(v.Bulk) == 0 {
		return v
	}
	pref := make([]*laneSlot, 0, len(v.Bulk))
	for _, s := range v.Bulk {
		if s.isPreferredBulk() && !isStalled(s) {
			pref = append(pref, s)
		}
	}
	v.PreferredBulk = pref
	return v
}

func (s *laneSlot) isPreferredBulk() bool {
	if s == nil || s.health == nil || s.health.State() != LaneHealthy {
		return false
	}
	if blocked := time.Duration(s.writeBlocked.Load()); blocked > 0 {
		thresh := max(200*time.Millisecond, 2*s.health.RTT())
		if blocked >= thresh {
			return false
		}
	}
	if cap(s.sendCh) > 0 && len(s.sendCh) >= cap(s.sendCh) {
		return false
	}
	return true
}

func buildView(lanes []*laneSlot, layout *PathLayout, epoch PacketEpoch) RouteView {
	v := RouteView{SessionID: epoch.SessionID, Generation: epoch.Generation, PathID: epoch.PathID}
	for _, s := range lanes {
		if s == nil || !s.matchesRoute(layout, epoch) {
			continue
		}
		v.Eligible = append(v.Eligible, s)
		if s.bulkRole(v.PathID) {
			v.Bulk = append(v.Bulk, s)
			if s.isPreferredBulk() {
				v.PreferredBulk = append(v.PreferredBulk, s)
			}
		} else {
			v.Express = s
		}
	}
	return v
}
func (s *laneSlot) isBulkForSend() bool {
	if lc := s.active.Load(); lc != nil {
		return s.bulkRole(lc.pathID)
	}
	if r := LaneRole(s.dynamicRole.Load()); r != 0 {
		return r == RoleBulk
	}
	return s.isBulk
}
func (s *laneSlot) bulkRole(path uint8) bool {
	if path == 0 {
		return s.id != 0
	}
	if r := LaneRole(s.dynamicRole.Load()); r != 0 {
		return r == RoleBulk
	}
	return s.isBulk
}
func (e *Engine) viewLocked() RouteView {
	if !e.layered() {
		return buildView(e.lanes, nil, PacketEpoch{SessionID: e.SessionID()}).WithBulkFilter(isSlotStalled)
	}
	return buildView(e.lanes, e.cfg.layout, PacketEpoch{e.SessionID(), e.path.CommittedGen, uint8(e.sendPath.Load())}).WithBulkFilter(isSlotStalled)
}
func (pc *PeerContext) viewLocked() RouteView {
	var sid uint64
	if pc.dedup != nil {
		sid = pc.dedup.SessionID()
	}
	if !pc.layered {
		return buildView(pc.lanes, nil, PacketEpoch{SessionID: sid}).WithBulkFilter(isSlotStalled)
	}
	return buildView(pc.lanes, pc.layoutLocked(), PacketEpoch{sid, pc.path.CommittedGen, pc.path.ActivePathID}).WithBulkFilter(isSlotStalled)
}
func (v RouteView) express(hash uint32) *laneSlot {
	if v.Express != nil {
		return v.Express
	}
	if v.PathID == 0 && len(v.Bulk) > 0 {
		return v.Bulk[0]
	}
	return scoredChoice(v.BulkCandidates(), nil, hash)
}
func (v RouteView) bulk(hash uint32) *laneSlot {
	if len(v.PreferredBulk) > 0 {
		return v.PreferredBulk[hash%uint32(len(v.PreferredBulk))]
	}
	if len(v.Bulk) == 0 {
		return v.Express
	}
	for i := range v.Bulk {
		s := v.Bulk[(int(hash%uint32(len(v.Bulk)))+i)%len(v.Bulk)]
		if s.health.State() == LaneHealthy {
			return s
		}
	}
	if v.Express != nil && v.Express.health.State() == LaneHealthy {
		return v.Express
	}
	return v.Bulk[hash%uint32(len(v.Bulk))]
}

func (v RouteView) learn(lanes []*laneSlot, tcp *FlowCoherencyTable, udp *udpFlowTable, lc *laneConn, m PacketMeta, size int, dual bool, now time.Time) {
	s := v.lane(lc.laneID)
	if s == nil || !s.current(lc) || m.Fragmented {
		return
	}
	if v.PathID != 0 && m.ordinaryUDP() {
		udp.bind(m, now, v, s)
	}
	if m.Proto == ProtoTCP && tcp != nil {
		key, _ := FlowKeyFromMeta(m)
		tcp.observeInboundKey(key, m.SymFlowHash, s.id, size, m.IsTCPSYN, dual, now, lanes, v)
	}
}

// Keep the global slice for TCP bindings. Only the candidate selector receives a subset.
func (v RouteView) choose(lanes []*laneSlot, tcp *FlowCoherencyTable, routes *datagramRoutes, m PacketMeta, size int, now time.Time) (*laneSlot, bool) {
	if m.Fragmented {
		return routes.fragment(m, now, v), true
	}
	if v.PathID != 0 && m.ordinaryUDP() {
		return routes.udp.bind(m, now, v, nil), true
	}
	if m.Proto == ProtoTCP && tcp != nil {
		key, _ := FlowKeyFromMeta(m)
		isRSTOnly := (m.TCPFlags&TCPFlagRST) != 0 && (m.TCPFlags&TCPFlagFIN) == 0
		if s, pin := tcp.pickOrPinKey(key, m.SymFlowHash, size, m.IsTCPSYN, m.IsTCPFINRST, isRSTOnly, now, lanes, v); pin {
			return s, true
		}
		if !m.IsExpress {
			if s := tcp.graduatedBulkLaneKey(key, m.SymFlowHash, now, lanes, v); s != nil {
				return s, false
			}
		}
	}
	if m.IsExpress {
		return v.express(m.FlowHash), true
	}
	var chosen *laneSlot
	if v.PathID == 0 {
		// Preserve the v1.1 hash over configured slots when the hashed bulk lane
		// is preferred/healthy; otherwise deprioritize stalled lanes while healthy
		// same-path Bulk lanes exist.
		if len(v.PreferredBulk) > 0 {
			for i := 0; i < len(lanes)-1; i++ {
				id := 1 + (SelectBulkLane(m.FlowHash, len(lanes))-1+i)%(len(lanes)-1)
				if s := v.lane(id); s != nil && slices.Contains(v.PreferredBulk, s) {
					chosen = s
					break
				}
			}
		}
		if chosen == nil {
			for i := 0; i < len(lanes)-1; i++ {
				id := 1 + (SelectBulkLane(m.FlowHash, len(lanes))-1+i)%(len(lanes)-1)
				if s := v.lane(id); s != nil {
					chosen = s
					break
				}
			}
		}
		if chosen == nil {
			chosen = v.Express
		}
	} else {
		chosen = v.bulk(m.FlowHash)
	}
	if m.Proto == ProtoTCP && tcp != nil && chosen != nil && chosen.bulkRole(v.PathID) {
		key, _ := FlowKeyFromMeta(m)
		tcp.bindGraduatedBulk(key, m.SymFlowHash, chosen.id, now)
	}
	return chosen, false
}

func (s *laneSlot) epochLocked() PacketEpoch {
	if e := s.client; e != nil {
		if e.layered() {
			return PacketEpoch{e.SessionID(), e.path.CommittedGen, uint8(e.sendPath.Load())}
		}
		return PacketEpoch{SessionID: e.SessionID()}
	}
	if pc := s.peer; pc != nil {
		return PacketEpoch{pc.dedup.SessionID(), pc.path.CommittedGen, pc.path.ActivePathID}
	}
	return PacketEpoch{}
}

// Use the same eligibility predicate on dequeue and immediately before
// writing, without allocating a new candidate list for every block.
func (s *laneSlot) matchesRoute(layout *PathLayout, epoch PacketEpoch) bool {
	lc := s.active.Load()
	if lc == nil || lc.pathID != epoch.PathID || !s.isHealthyForSend() {
		return false
	}
	if layout == nil {
		return epoch.PathID == 0
	}
	return epoch.PathID != 0 && s.id >= 0 && s.id < len(layout.Lanes) && layout.Lanes[s.id].PathID == epoch.PathID &&
		lc.sessionID == epoch.SessionID && lc.Verified()
}
func (s *laneSlot) eligibleLocked(epoch PacketEpoch) bool {
	if epoch != s.epochLocked() {
		return false
	}
	var layout *PathLayout
	if s.client != nil && s.client.layered() {
		layout = s.client.cfg.layout
	}
	if s.peer != nil && s.peer.layered {
		layout = s.peer.layoutLocked()
	}
	return s.matchesRoute(layout, epoch)
}
func (s *laneSlot) accepts(p outboundPacket) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return p.owner == s.queue.Load() && s.eligibleLocked(p.epoch)
}

func failoverPacketAcrossLanes(lanes []*laneSlot, failed *laneSlot, p outboundPacket, enqueue func(*laneSlot, outboundPacket) bool) bool {
	failed.mu.Lock()
	defer failed.mu.Unlock()
	if p.retried || p.owner != failed.queue.Load() {
		p.release()
		return false
	}
	var v RouteView
	switch {
	case failed.client != nil:
		e := failed.client
		if e.layered() && e.sendPath.Load() == 0 {
			if len(e.heldRetry)+len(e.held) >= e.cfg.ExpressQueueCap {
				p.release()
				return false
			}
			e.heldRetry = append(e.heldRetry, p)
			return true
		}
		v = e.viewLocked()
	case failed.peer != nil:
		v = failed.peer.viewLocked()
	default:
		v = legacyView(lanes)
	}
	p.release()
	return v.retry(failed, p, enqueue)
}

// Both copies share their actual destinations under the route lock.
// The first retry in a new epoch chooses and accounts for the flow once.
type dualRoute struct {
	epoch PacketEpoch
	lanes [2]*laneSlot
}

func (v RouteView) retry(failed *laneSlot, p outboundPacket, enqueue func(*laneSlot, outboundPacket) bool) bool {
	if p.epoch.SessionID != v.SessionID {
		return false
	}
	same := p.epoch == v.epoch()
	samePath := p.epoch.PathID == v.PathID
	p.retried = true
	p.epoch = v.epoch()
	var other *laneSlot
	if d := p.dual; d != nil {
		if d.epoch != p.epoch {
			*d = dualRoute{epoch: p.epoch}
		}
		other = d.lanes[1-p.copyIndex]
	}
	try := func(s *laneSlot) bool {
		if s == nil || s == other || (same && s == failed) || len(s.sendCh) == cap(s.sendCh) {
			return false
		}
		if !enqueue(s, p) {
			return false
		}
		if p.dual != nil {
			p.dual.lanes[p.copyIndex] = s
		}
		return true
	}
	m := ParseAndClassify(p.data)
	var first *laneSlot
	switch {
	case samePath && !same && v.contains(failed):
		// A higher generation on the same path retains the flow counters.
		first = failed
	case other != nil:
		first = scoredChoice(v.Eligible, other, m.SymFlowHash^0x9e3779b9)
	case !samePath || m.Fragmented || (v.PathID != 0 && m.ordinaryUDP()):
		// A lost Bulk must rebind UDP and fragments before the next packet.
		if e := failed.client; e != nil {
			first, _ = v.choose(e.lanes, e.flowPin, &e.datagramRoutes, m, len(p.data), time.Now())
		} else if pc := failed.peer; pc != nil {
			first, _ = v.choose(pc.lanes, pc.flowPin, &pc.datagramRoutes, m, len(p.data), time.Now())
		}
	}
	if try(first) {
		return true
	}
	for _, s := range v.Eligible {
		if s != first && try(s) {
			return true
		}
	}
	return false
}
