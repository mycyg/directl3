package directl3

import (
	"fmt"
	"hash/crc32"
	"maps"
	"net"
	"sort"
	"strconv"
	"time"
)

const (
	LayeredMode    = "layered"
	StandbyPrimary = "primary"
	StandbyHot     = "hot"
	StandbyCold    = "cold"
)

type LaneRole uint8

const (
	RoleExpress LaneRole = 1
	RoleBulk    LaneRole = 2
)

type LaneSpec struct {
	ID     uint8    `json:"id"`
	PathID uint8    `json:"path_id"`
	Role   LaneRole `json:"role"`
}
type PathLayout struct {
	Version uint8
	Lanes   []LaneSpec
	ByPath  map[uint8][]uint8
	Digest  uint32
}

func NewPathLayout(specs []LaneSpec) (*PathLayout, error) {
	if len(specs) == 0 || len(specs) > 16 {
		return nil, fmt.Errorf("path_layout: expected 1..16 lanes")
	}
	l := &PathLayout{Version: 1, Lanes: append([]LaneSpec(nil), specs...), ByPath: make(map[uint8][]uint8)}
	sort.Slice(l.Lanes, func(i, j int) bool { return l.Lanes[i].ID < l.Lanes[j].ID })
	b := []byte{l.Version, byte(len(specs))}
	var express [5]int
	for i, s := range l.Lanes {
		if int(s.ID) != i || s.PathID < 1 || s.PathID > 4 || (s.Role != RoleExpress && s.Role != RoleBulk) {
			return nil, fmt.Errorf("path_layout: invalid lane at index %d: %+v", i, s)
		}
		if s.Role == RoleExpress {
			express[s.PathID]++
		}
		l.ByPath[s.PathID] = append(l.ByPath[s.PathID], s.ID)
		b = append(b, s.ID, s.PathID, byte(s.Role))
	}
	for id := range l.ByPath {
		if express[id] != 1 {
			return nil, fmt.Errorf("path %d requires exactly one Express", id)
		}
	}
	l.Digest = crc32.Checksum(b, crc32.MakeTable(crc32.Castagnoli))
	return l, nil
}

func listenPort(addr string) uint16 {
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	n, err := strconv.ParseUint(p, 10, 16)
	if err != nil {
		return 0
	}
	return uint16(n)
}

// path_layout is authoritative for the slot count. The Exit maps local TCP
// ports to path IDs independently of client dial addresses and priorities.
func (c *Config) normalizeLayout() error {
	c.layout = nil
	if c.EntryFailover.Mode != LayeredMode && c.PathLayout == nil && c.ListenPaths == nil {
		if c.Mode == ModeClient {
			for _, entry := range c.Entries {
				if entry.PathID != 0 || entry.StandbyMode != "" {
					return fmt.Errorf("entry %s: path_id requires path_layout", entry.Name)
				}
			}
		}
		return nil
	}
	if c.Transport == TransportConnectIP {
		return fmt.Errorf("layered mode excludes connect-ip")
	}
	l, err := NewPathLayout(c.PathLayout)
	if err != nil {
		return err
	}
	seen := make(map[uint8]bool)
	bind := func(id uint8) error {
		if seen[id] || len(l.ByPath[id]) == 0 {
			return fmt.Errorf("duplicate or unknown path_id %d", id)
		}
		seen[id] = true
		return nil
	}
	if c.Mode == ModeClient {
		f := &c.EntryFailover
		if f.CommonFailureWindow <= 0 {
			f.CommonFailureWindow = Duration(10 * time.Second)
		}
		if f.StandbyFreshness <= 0 {
			f.StandbyFreshness = Duration(c.Health.RTTProbeInterval)
			if f.StandbyFreshness <= 0 {
				f.StandbyFreshness = Duration(DefaultRTTProbeInterval)
			}
		}
		if f.WarmupQueueThreshold <= 0 {
			f.WarmupQueueThreshold = Duration(150 * time.Millisecond)
		}
		if f.WarmupQueueWindow <= 0 {
			f.WarmupQueueWindow = Duration(time.Second)
		}
		if f.RecoveryStableWindow <= 0 {
			f.RecoveryStableWindow = Duration(30 * time.Second)
		}
		if f.FailbackCheckInterval <= 0 {
			f.FailbackCheckInterval = f.ProbeStandbyInterval
		}
		if f.HandshakeQuietWindow <= 0 {
			f.HandshakeQuietWindow = Duration(time.Second)
		}
		ordered := make([]*EntryConfig, len(c.Entries))
		for i := range ordered {
			ordered[i] = &c.Entries[i]
		}
		sort.SliceStable(ordered, func(i, j int) bool { return ordered[i].Priority < ordered[j].Priority })
		for i, e := range ordered {
			if e.StandbyMode == "" {
				e.StandbyMode = []string{StandbyPrimary, StandbyHot, StandbyCold}[min(i, 2)]
			}
			if e.StandbyMode != StandbyPrimary && e.StandbyMode != StandbyHot && e.StandbyMode != StandbyCold {
				return fmt.Errorf("entry %s: invalid standby_mode %q", e.Name, e.StandbyMode)
			}
			if (i == 0) != (e.StandbyMode == StandbyPrimary) {
				return fmt.Errorf("only highest priority entry may be primary")
			}

			if e.Transport == TransportConnectIP {
				return fmt.Errorf("layered entry %s excludes connect-ip", e.Name)
			}
			if err := bind(e.PathID); err != nil {
				return err
			}
		}
	} else {
		c.ListenPaths = maps.Clone(c.ListenPaths)
		if len(c.ListenPaths) != len(c.ListenAddrs) {
			return fmt.Errorf("listen_paths must map each listen port")
		}
		for _, addr := range c.ListenAddrs {
			port := listenPort(addr)
			if port == 0 {
				return fmt.Errorf("invalid layered listener %q", addr)
			}
			if err := bind(c.ListenPaths[port]); err != nil {
				return err
			}
		}
	}
	if len(seen) != len(l.ByPath) {
		return fmt.Errorf("path_layout: missing endpoint mapping")
	}
	c.EntryFailover.Mode = LayeredMode
	c.Lanes = len(l.Lanes)
	c.layout = l
	return nil
}
