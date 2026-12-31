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

	LayoutVersionV1 uint8 = 1
	LayoutVersionV2 uint8 = 2

	MaxPathsV13       = 4
	MaxLanesPerPath   = 5
	MaxLayoutLanesV13 = 20

	maxLayoutLanesV1 = 16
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

// NewPathLayout constructs a v1.2-compatible LayoutVersionV1 PathLayout.
func NewPathLayout(specs []LaneSpec) (*PathLayout, error) {
	return NewPathLayoutVersion(LayoutVersionV1, specs)
}

// NewPathLayoutVersion validates specs and constructs a versioned PathLayout.
//
//   - Version 0 or LayoutVersionV1 (1): preserves exact v1.2 limits (1..16 lanes)
//     and exact v1.2 CRC32C Digest bytes.
//   - LayoutVersionV2 (2): allows up to MaxLayoutLanesV13 (20) lanes across up to
//     MaxPathsV13 (4) paths with at most MaxLanesPerPath (5) lanes per path
//     (1 Express + 0..4 Bulk), and computes a domain-separated V2 CRC32C Digest
//     that never collides with V1 digests.
func NewPathLayoutVersion(version uint8, specs []LaneSpec) (*PathLayout, error) {
	if version == 0 {
		version = LayoutVersionV1
	}
	var maxLanes int
	switch version {
	case LayoutVersionV1:
		maxLanes = maxLayoutLanesV1
	case LayoutVersionV2:
		maxLanes = MaxLayoutLanesV13
	default:
		return nil, fmt.Errorf("path_layout: unsupported version %d", version)
	}
	if len(specs) == 0 || len(specs) > maxLanes {
		return nil, fmt.Errorf("path_layout: expected 1..%d lanes", maxLanes)
	}
	l := &PathLayout{
		Version: version,
		Lanes:   append([]LaneSpec(nil), specs...),
		ByPath:  make(map[uint8][]uint8),
	}
	sort.Slice(l.Lanes, func(i, j int) bool { return l.Lanes[i].ID < l.Lanes[j].ID })

	var b []byte
	if version == LayoutVersionV1 {
		b = make([]byte, 0, 2+3*len(specs))
		b = append(b, l.Version, byte(len(specs)))
	} else {
		// Domain-separated V2 digest prefix so V2 never collides with V1 even on identical specs.
		b = make([]byte, 0, 6+3*len(specs))
		b = append(b, 'D', 'L', '3', 'V', l.Version, byte(len(specs)))
	}

	var express [MaxPathsV13 + 1]int
	for i, s := range l.Lanes {
		if int(s.ID) != i || s.PathID < 1 || s.PathID > MaxPathsV13 || (s.Role != RoleExpress && s.Role != RoleBulk) {
			return nil, fmt.Errorf("path_layout: invalid lane at index %d: %+v", i, s)
		}
		if s.Role == RoleExpress {
			express[s.PathID]++
		}
		l.ByPath[s.PathID] = append(l.ByPath[s.PathID], s.ID)
		b = append(b, s.ID, s.PathID, byte(s.Role))
	}
	for id, ids := range l.ByPath {
		if express[id] != 1 {
			return nil, fmt.Errorf("path %d requires exactly one Express", id)
		}
		if version == LayoutVersionV2 && len(ids) > MaxLanesPerPath {
			return nil, fmt.Errorf("path %d exceeds v2 limit of %d lanes (got %d)", id, MaxLanesPerPath, len(ids))
		}
	}
	l.Digest = crc32.Checksum(b, crc32.MakeTable(crc32.Castagnoli))
	return l, nil
}

// Default4Path20SlotLayout returns the canonical DirectL3 v1.3 4-path, 20-slot
// LayoutVersionV2 specification (Path 1: 0..4, Path 2: 5..9, Path 3: 10..14,
// Path 4: 15..19; each path has 1 Express + 4 Bulk slots).
func Default4Path20SlotLayout() []LaneSpec {
	specs := make([]LaneSpec, 0, MaxLayoutLanesV13)
	for p := uint8(1); p <= MaxPathsV13; p++ {
		base := (p - 1) * MaxLanesPerPath
		specs = append(specs, LaneSpec{ID: base, PathID: p, Role: RoleExpress})
		for offset := uint8(1); offset < MaxLanesPerPath; offset++ {
			specs = append(specs, LaneSpec{ID: base + offset, PathID: p, Role: RoleBulk})
		}
	}
	return specs
}

// PathExpressSlotID returns the single Express slot ID assigned to pathID, or
// (0, false) if the layout is nil or pathID has no Express slot.
func (l *PathLayout) PathExpressSlotID(pathID uint8) (int, bool) {
	if l == nil || pathID == 0 {
		return 0, false
	}
	for _, id := range l.ByPath[pathID] {
		if int(id) < len(l.Lanes) && l.Lanes[id].Role == RoleExpress {
			return int(id), true
		}
	}
	return 0, false
}

// PathBulkSlotIDs returns the Bulk slot IDs assigned to pathID in ascending
// slot ID order, or nil if the layout is nil or pathID has no Bulk slots.
func (l *PathLayout) PathBulkSlotIDs(pathID uint8) []int {
	if l == nil || pathID == 0 {
		return nil
	}
	ids := l.ByPath[pathID]
	if len(ids) == 0 {
		return nil
	}
	var out []int
	for _, id := range ids {
		if int(id) < len(l.Lanes) && l.Lanes[id].Role == RoleBulk {
			out = append(out, int(id))
		}
	}
	return out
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
	c.compatLayoutV1 = nil
	if c.LayoutVersion != 0 && c.LayoutVersion != LayoutVersionV1 && c.LayoutVersion != LayoutVersionV2 {
		return fmt.Errorf("path_layout: unsupported layout_version %d", c.LayoutVersion)
	}
	if c.EntryFailover.Mode != LayeredMode && c.PathLayout == nil && c.ListenPaths == nil {
		if c.LayoutVersion == LayoutVersionV2 {
			return fmt.Errorf("layout_version %d requires path_layout", c.LayoutVersion)
		}
		if len(c.CompatLayoutV1) > 0 {
			return fmt.Errorf("compat_layout_v1 requires path_layout")
		}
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
	layoutVersion := c.LayoutVersion
	if layoutVersion == 0 {
		layoutVersion = LayoutVersionV1
		if len(c.PathLayout) > maxLayoutLanesV1 {
			layoutVersion = LayoutVersionV2
		}
	}
	l, err := NewPathLayoutVersion(layoutVersion, c.PathLayout)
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
			if f.AdaptivePrimary {
				f.RecoveryStableWindow = Duration(60 * time.Second)
			} else {
				f.RecoveryStableWindow = Duration(30 * time.Second)
			}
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
	if len(c.CompatLayoutV1) > 0 {
		cl, err := NewPathLayoutVersion(LayoutVersionV1, c.CompatLayoutV1)
		if err != nil {
			return fmt.Errorf("compat_layout_v1: %w", err)
		}
		if c.Mode == ModeServer {
			for pid := range cl.ByPath {
				if !seen[pid] {
					return fmt.Errorf("compat_layout_v1: path_id %d missing from listen_paths", pid)
				}
			}
			c.compatLayoutV1 = cl
		}
	}
	c.EntryFailover.Mode = LayeredMode
	c.LayoutVersion = l.Version
	c.Lanes = len(l.Lanes)
	if c.compatLayoutV1 != nil && len(c.compatLayoutV1.Lanes) > c.Lanes {
		c.Lanes = len(c.compatLayoutV1.Lanes)
	}
	c.layout = l
	return nil
}
