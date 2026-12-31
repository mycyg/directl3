package directl3

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

const (
	ModeClient = "client"
	ModeServer = "server"

	// Transport identifiers matching pkg/directl3/transport.
	TransportRealityStd = "reality-std"
	TransportLowEntropy = "lowentropy"
	TransportConnectIP  = "connect-ip"

	// Legacy framer aliases mapped transparently to v1 Transport values.
	FramerReality    = "reality"
	FramerLowEntropy = "lowentropy"

	DefaultTunName          = "tun-dl3"
	DefaultTunMTU           = 1380
	DefaultLanes            = 5
	DefaultBulkQueueCap     = 112
	DefaultBulkECNThreshold = 56
	DefaultExpressQueueCap  = 128
	DefaultNotsentLowat     = 98304 // 96 KiB on bulk lanes & single-lane; Lane 0 multi-lane stays 16 KiB
	DefaultBulkCC           = "bbr"
	DefaultBrutalCwndGain   = 20 // 2.0x in tenths
	DefaultDrainIdle        = 10 * time.Second
	DefaultDrainMax         = 30 * time.Second
	DefaultStatsInterval    = 10 * time.Second
	DefaultStatsFile        = "/tmp/directl3-stats.json"
	DefaultDialTimeout      = 8 * time.Second
	DefaultHandshakeTimeout = 10 * time.Second
	DefaultLowEntropySplit  = 3 * time.Millisecond
	DefaultRealityMaxDiff   = 60 * time.Second
	DefaultConnectIPPath    = "/.well-known/masque/ip/*/*/"

	DefaultFailoverMode         = "active-standby"
	DefaultUnhealthyLaneRatio   = 0.5
	DefaultProbeStandbyInterval = 60 * time.Second
	DefaultFailbackHealthy      = 3
	DefaultFailbackIdleKBps     = 200.0

	DefaultSoftDegradeWindow  = 5 * time.Second
	DefaultQualityWindow      = 10 * time.Second
	DefaultPromotionGainRatio = 0.75
	DefaultPromotionGainMs    = 30.0
	DefaultSoftSwitchHold     = 30 * time.Second
)

// TCPMetricsSettings configures periodic kernel TCP_INFO / TCP_MAXSEG polling.
type TCPMetricsSettings struct {
	Enabled            bool     `json:"enabled"`
	ActiveInterval     Duration `json:"active_interval,omitempty"`
	SuspectInterval    Duration `json:"suspect_interval,omitempty"`
	IdleInterval       Duration `json:"idle_interval,omitempty"`
	HotStandbyInterval Duration `json:"hot_standby_interval,omitempty"`
}

// DefaultTCPMetricsSettings returns the DirectL3 v1.3 Phase 1 telemetry polling defaults.
func DefaultTCPMetricsSettings() TCPMetricsSettings {
	return TCPMetricsSettings{
		Enabled:            true,
		ActiveInterval:     Duration(TCPMetricsIntervalActive),
		SuspectInterval:    Duration(TCPMetricsIntervalSuspect),
		IdleInterval:       Duration(TCPMetricsIntervalIdle),
		HotStandbyInterval: Duration(TCPMetricsIntervalHotStandby),
	}
}

// NormalizeAndValidate fills missing defaults and validates polling intervals.
func (s *TCPMetricsSettings) NormalizeAndValidate() error {
	if s.ActiveInterval < 0 || s.SuspectInterval < 0 || s.IdleInterval < 0 || s.HotStandbyInterval < 0 {
		return errors.New("tcp_metrics intervals must be >= 0")
	}
	if s.ActiveInterval == 0 {
		s.ActiveInterval = Duration(TCPMetricsIntervalActive)
	}
	if s.SuspectInterval == 0 {
		s.SuspectInterval = Duration(TCPMetricsIntervalSuspect)
	}
	if s.IdleInterval == 0 {
		s.IdleInterval = Duration(TCPMetricsIntervalIdle)
	}
	if s.HotStandbyInterval == 0 {
		s.HotStandbyInterval = Duration(TCPMetricsIntervalHotStandby)
	}
	return nil
}

// FlowScheduleSettings configures same-path graduated Flowlet and Emergency Stall migration.
type FlowScheduleSettings struct {
	Mode               string   `json:"mode,omitempty"` // "adaptive" (default) or "static"
	Migration          bool     `json:"migration"`
	StallMin           Duration `json:"stall_min,omitempty"`
	MigrationGainMs    float64  `json:"migration_gain_ms,omitempty"`
	MigrationGainRatio float64  `json:"migration_gain_ratio,omitempty"`
}

// DefaultFlowScheduleSettings returns the DirectL3 v1.3 Phase 1 flow scheduler defaults.
func DefaultFlowScheduleSettings() FlowScheduleSettings {
	def := DefaultFlowScheduleConfig()
	return FlowScheduleSettings{
		Mode:               "adaptive",
		Migration:          true,
		StallMin:           Duration(def.EmergencyAckStallMin),
		MigrationGainMs:    float64(def.NormalMinDeltaETA) / float64(time.Millisecond),
		MigrationGainRatio: def.NormalMinETARatio,
	}
}

// NormalizeAndValidate fills missing defaults and validates flow scheduling settings.
func (s *FlowScheduleSettings) NormalizeAndValidate() error {
	s.Mode = strings.ToLower(strings.TrimSpace(s.Mode))
	if s.Mode == "" {
		s.Mode = "adaptive"
	}
	if s.Mode != "adaptive" && s.Mode != "static" {
		return fmt.Errorf("invalid flow_schedule.mode %q: must be \"adaptive\" or \"static\"", s.Mode)
	}
	if s.StallMin < 0 {
		return fmt.Errorf("flow_schedule.stall_min %v must be >= 0", s.StallMin.Duration())
	}
	if s.MigrationGainMs < 0 {
		return fmt.Errorf("flow_schedule.migration_gain_ms %v must be >= 0", s.MigrationGainMs)
	}
	if s.MigrationGainRatio < 0 {
		return fmt.Errorf("flow_schedule.migration_gain_ratio %v must be >= 0", s.MigrationGainRatio)
	}
	def := DefaultFlowScheduleConfig()
	if s.StallMin == 0 {
		s.StallMin = Duration(def.EmergencyAckStallMin)
	}
	if s.MigrationGainMs == 0 {
		s.MigrationGainMs = float64(def.NormalMinDeltaETA) / float64(time.Millisecond)
	}
	if s.MigrationGainRatio == 0 {
		s.MigrationGainRatio = def.NormalMinETARatio
	}
	return nil
}

// ToFlowScheduleConfig translates user settings into a FlowScheduleConfig.
func (s FlowScheduleSettings) ToFlowScheduleConfig() FlowScheduleConfig {
	cfg := DefaultFlowScheduleConfig()
	if d := s.StallMin.Duration(); d > 0 {
		cfg.EmergencyAckStallMin = d
	}
	if s.MigrationGainMs > 0 {
		cfg.NormalMinDeltaETA = time.Duration(s.MigrationGainMs * float64(time.Millisecond))
	}
	if s.MigrationGainRatio > 1.0 {
		cfg.NormalMinETARatio = s.MigrationGainRatio
	}
	cfg.normalize()
	return cfg
}

// Duration wraps time.Duration for human-readable JSON marshaling/unmarshaling.
type Duration time.Duration

func (d Duration) Duration() time.Duration {
	return time.Duration(d)
}

func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(d).String())
}

func (d *Duration) UnmarshalJSON(b []byte) error {
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	parsed, err := parseFlexibleDuration(v)
	if err != nil {
		return err
	}
	*d = Duration(parsed)
	return nil
}

func parseFlexibleDuration(v any) (time.Duration, error) {
	switch val := v.(type) {
	case nil:
		return 0, nil
	case float64:
		return time.Duration(val), nil
	case string:
		s := strings.TrimSpace(val)
		if s == "" {
			return 0, nil
		}
		return time.ParseDuration(s)
	default:
		return 0, fmt.Errorf("invalid duration value %v", v)
	}
}

// EntryConfig defines a single generic TCP entry endpoint in the client's
// priority-ordered multi-entry -> single-exit failover list.
type EntryConfig struct {
	StandbyMode string `json:"standby_mode,omitempty"`
	PathID      uint8  `json:"path_id,omitempty"`
	Name        string `json:"name"`
	Addr        string `json:"addr"`
	Transport   string `json:"transport,omitempty"`
	Priority    int    `json:"priority"`
	ServerName  string `json:"server_name,omitempty"`
	PublicKey   string `json:"public_key,omitempty"`
	ShortID     string `json:"short_id,omitempty"`
}

// EntryFailoverConfig configures generic active-standby multi-entry failover and
// idle-aware failback to higher-priority entries.
type EntryFailoverConfig struct {
	CommonFailureWindow   Duration `json:"common_failure_window,omitempty"`
	StandbyFreshness      Duration `json:"standby_freshness,omitempty"`
	WarmupQueueThreshold  Duration `json:"warmup_queue_threshold,omitempty"`
	WarmupQueueWindow     Duration `json:"warmup_queue_window,omitempty"`
	RecoveryStableWindow  Duration `json:"recovery_stable_window,omitempty"`
	FailbackCheckInterval Duration `json:"failback_check_interval,omitempty"`
	HandshakeQuietWindow  Duration `json:"handshake_quiet_window,omitempty"`

	Mode                  string   `json:"mode"`                    // default "active-standby"
	UnhealthyLaneRatio    float64  `json:"unhealthy_lane_ratio"`    // default 0.5
	ProbeStandbyInterval  Duration `json:"probe_standby_interval"`  // default 60s
	FailbackHealthyChecks int      `json:"failback_healthy_checks"` // default 3
	FailbackIdleKBps      float64  `json:"failback_idle_kbps"`      // default 200

	// DirectL3 v1.3 Phase 1 Adaptive Primary Grey-Failure controls (default false for v1.2 compat).
	AdaptivePrimary    bool     `json:"adaptive_primary,omitempty"`
	SoftDegradeWindow  Duration `json:"soft_degrade_window,omitempty"`
	QualityWindow      Duration `json:"quality_window,omitempty"`
	PromotionGainRatio float64  `json:"promotion_gain_ratio,omitempty"`
	PromotionGainMs    float64  `json:"promotion_gain_ms,omitempty"`
	SoftSwitchHold     Duration `json:"soft_switch_hold,omitempty"`
}

// DefaultEntryFailoverConfig returns the Rev 2 default multi-entry failover config.
func DefaultEntryFailoverConfig() EntryFailoverConfig {
	return EntryFailoverConfig{
		Mode:                  DefaultFailoverMode,
		UnhealthyLaneRatio:    DefaultUnhealthyLaneRatio,
		ProbeStandbyInterval:  Duration(DefaultProbeStandbyInterval),
		FailbackHealthyChecks: DefaultFailbackHealthy,
		FailbackIdleKBps:      DefaultFailbackIdleKBps,
	}
}

// NormalizeAndValidate fills missing defaults and validates failover settings.
func (c *EntryFailoverConfig) NormalizeAndValidate() error {
	c.Mode = strings.ToLower(strings.TrimSpace(c.Mode))
	if c.Mode == "" {
		c.Mode = DefaultFailoverMode
	}
	if c.Mode != DefaultFailoverMode && c.Mode != LayeredMode {
		return fmt.Errorf("invalid entry_failover.mode %q: must be %q or layered", c.Mode, DefaultFailoverMode)
	}
	if c.UnhealthyLaneRatio <= 0 {
		c.UnhealthyLaneRatio = DefaultUnhealthyLaneRatio
	}
	if c.UnhealthyLaneRatio > 1.0 {
		return fmt.Errorf("entry_failover.unhealthy_lane_ratio %v out of (0, 1]", c.UnhealthyLaneRatio)
	}
	if c.ProbeStandbyInterval <= 0 {
		c.ProbeStandbyInterval = Duration(DefaultProbeStandbyInterval)
	}
	if c.FailbackHealthyChecks <= 0 {
		c.FailbackHealthyChecks = DefaultFailbackHealthy
	}
	if c.FailbackIdleKBps <= 0 {
		c.FailbackIdleKBps = DefaultFailbackIdleKBps
	}
	if c.SoftDegradeWindow < 0 || c.QualityWindow < 0 || c.SoftSwitchHold < 0 {
		return errors.New("entry_failover adaptive durations must be >= 0")
	}
	if c.PromotionGainRatio < 0 || c.PromotionGainMs < 0 {
		return errors.New("entry_failover promotion thresholds must be >= 0")
	}
	if c.AdaptivePrimary {
		if c.SoftDegradeWindow == 0 {
			c.SoftDegradeWindow = Duration(DefaultSoftDegradeWindow)
		}
		if c.QualityWindow == 0 {
			c.QualityWindow = Duration(DefaultQualityWindow)
		}
		if c.PromotionGainRatio == 0 {
			c.PromotionGainRatio = DefaultPromotionGainRatio
		}
		if c.PromotionGainMs == 0 {
			c.PromotionGainMs = DefaultPromotionGainMs
		}
		if c.SoftSwitchHold == 0 {
			c.SoftSwitchHold = Duration(DefaultSoftSwitchHold)
		}
	}
	return nil
}

// Config holds all runtime settings for DirectL3 v1.0 client or server.
type Config struct {
	LayoutVersion  uint8            `json:"layout_version,omitempty"`
	PathLayout     []LaneSpec       `json:"path_layout,omitempty"`
	CompatLayoutV1 []LaneSpec       `json:"compat_layout_v1,omitempty"`
	ListenPaths    map[uint16]uint8 `json:"listen_paths,omitempty"`
	layout         *PathLayout
	compatLayoutV1 *PathLayout
	Mode           string `json:"mode"`             // "client" or "server"
	Transport      string `json:"transport"`        // "reality-std" (default), "lowentropy", or "connect-ip"
	Framer         string `json:"framer,omitempty"` // legacy alias for Transport

	// Server multi-listen (single exit process sharing PeerTable & TUN).
	ListenAddrs []string `json:"listen_addrs,omitempty"` // e.g. [":443", ":8443"]
	Listen      string   `json:"listen,omitempty"`       // backward-compat single listen addr

	// REALITY (reality-std) settings.
	RealityPrivateKey                string   `json:"reality_private_key,omitempty"`
	RealityPublicKey                 string   `json:"reality_public_key,omitempty"`
	RealityDest                      string   `json:"reality_dest,omitempty"`
	RealityServerNames               []string `json:"reality_server_names,omitempty"`
	RealityServerName                string   `json:"reality_server_name,omitempty"`
	RealityShortID                   string   `json:"reality_short_id,omitempty"`
	RealityMaxTimeDiff               Duration `json:"reality_max_time_diff,omitempty"`
	RealityKeepECH                   bool     `json:"reality_keep_ech,omitempty"`
	RealityEnablePostHandshakeDetect bool     `json:"reality_enable_post_handshake_detect,omitempty"`

	// Connect-IP / TLS settings.
	TLSCertFile           string `json:"tls_cert_file,omitempty"`
	TLSKeyFile            string `json:"tls_key_file,omitempty"`
	TLSInsecureSkipVerify bool   `json:"tls_insecure_skip_verify,omitempty"`
	TLSServerName         string `json:"tls_server_name,omitempty"`
	ConnectIPPath         string `json:"connect_ip_path,omitempty"`

	// Multi-Peer auth (server: Peers[]; client: PeerID + TokenHex).
	Peers    []PeerConfig `json:"peers,omitempty"`
	PeerID   string       `json:"peer_id,omitempty"`
	TokenHex string       `json:"token_hex,omitempty"`

	// Generic Multi-Entry failover (client).
	Entries       []EntryConfig       `json:"entries,omitempty"`
	EntryFailover EntryFailoverConfig `json:"entry_failover"`
	Server        string              `json:"server,omitempty"` // backward-compat single server addr

	// TUN & Queueing & Socket Tuning.
	TunName          string `json:"tun_name"`
	TunMTU           int    `json:"tun_mtu"`
	TunCIDR          string `json:"tun_cidr,omitempty"`
	Lanes            int    `json:"lanes"`
	BulkQueueCap     int    `json:"bulk_queue_cap"`
	BulkECNThreshold int    `json:"bulk_ecn_threshold"`
	ExpressQueueCap     int    `json:"express_queue_cap"`
	NotsentLowat        int    `json:"notsent_lowat"`
	DynamicNotsentLowat bool   `json:"dynamic_notsent_lowat,omitempty"`
	UserTimeoutMs       int    `json:"user_timeout_ms"`
	BulkCC              string `json:"bulk_cc"`
	BrutalMbps          int    `json:"brutal_mbps,omitempty"`
	BrutalCwndGain      uint32 `json:"brutal_cwnd_gain"`

	// Embedded DirectL3 v1.0 / v1.3 subsystem configs.
	TFC           TFCConfig            `json:"tfc"`
	Health        HealthConfig         `json:"health"`
	Lifecycle     LifecycleConfig      `json:"lifecycle"`
	FallbackGuard FallbackGuardConfig  `json:"fallback_guard"`
	TCPMetrics    TCPMetricsSettings   `json:"tcp_metrics,omitempty"`
	FlowSchedule  FlowScheduleSettings `json:"flow_schedule,omitempty"`
	LaneScaling   LaneScalingConfig    `json:"lane_scaling,omitempty"`

	// Operational timers & stats.
	DrainIdle              Duration `json:"drain_idle"`
	DrainMax               Duration `json:"drain_max"`
	StatsInterval          Duration `json:"stats_interval"`
	StatsFile              string   `json:"stats_file"`
	DialTimeout            Duration `json:"dial_timeout"`
	HandshakeTimeout       Duration `json:"handshake_timeout"`
	LowEntropySplitDelay   Duration `json:"lowentropy_split_delay"`
	HandshakeCoherentBytes int      `json:"handshake_coherent_bytes,omitempty"`
	HandshakeCoherentTTL   Duration `json:"handshake_coherent_ttl,omitempty"`

	// Test hook ONLY: when true, client initializes dedupSeq at 0 instead of crypto/rand
	// so regression tests can deterministically force exact dedupID=1..N reuse across restarts.
	DeterministicDedupZero bool `json:"deterministic_dedup_zero,omitempty"`
}

// DefaultConfig returns a Config pre-populated with Rev 2 DirectL3 v1.0 defaults.
func DefaultConfig() Config {
	return Config{
		Transport:              TransportRealityStd,
		RealityMaxTimeDiff:     Duration(DefaultRealityMaxDiff),
		ConnectIPPath:          DefaultConnectIPPath,
		EntryFailover:          DefaultEntryFailoverConfig(),
		TunName:                DefaultTunName,
		TunMTU:                 DefaultTunMTU,
		Lanes:                  DefaultLanes,
		BulkQueueCap:           DefaultBulkQueueCap,
		BulkECNThreshold:       DefaultBulkECNThreshold,
		ExpressQueueCap:        DefaultExpressQueueCap,
		NotsentLowat:           DefaultNotsentLowat,
		DynamicNotsentLowat:    true,
		UserTimeoutMs:          DefaultTCPUserTimeoutMs,
		BulkCC:                 DefaultBulkCC,
		BrutalCwndGain:         DefaultBrutalCwndGain,
		TFC:                    DefaultTFCConfig(),
		Health:                 DefaultHealthConfig(),
		Lifecycle:              DefaultLifecycleConfig(),
		FallbackGuard:          DefaultFallbackGuardConfig(),
		TCPMetrics:             DefaultTCPMetricsSettings(),
		FlowSchedule:           DefaultFlowScheduleSettings(),
		LaneScaling:            DefaultLaneScalingConfig(),
		DrainIdle:              Duration(DefaultDrainIdle),
		DrainMax:               Duration(DefaultDrainMax),
		StatsInterval:          Duration(DefaultStatsInterval),
		StatsFile:              DefaultStatsFile,
		DialTimeout:            Duration(DefaultDialTimeout),
		HandshakeTimeout:       Duration(DefaultHandshakeTimeout),
		LowEntropySplitDelay:   Duration(DefaultLowEntropySplit),
		HandshakeCoherentBytes: DefaultHandshakeCoherentBytes,
		HandshakeCoherentTTL:   Duration(DefaultHandshakeCoherentTTL),
	}
}

// LoadConfigFile loads JSON configuration overlaid onto DefaultConfig.
// Supports human-readable duration strings (e.g. "3m", "6m", "2.5s") in both
// top-level fields and embedded subsystem objects (tfc, health, lifecycle, fallback_guard).
func LoadConfigFile(path string) (Config, error) {
	cfg := DefaultConfig()
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("parse config %s: %w", path, err)
	}
	return cfg, nil
}

// UnmarshalJSON parses JSON into Config while also accepting human-readable
// snake_case fields and duration strings ("3m", "150ms", etc.) inside the
// embedded TFC, Health, Lifecycle, and FallbackGuard sections.
func (c *Config) UnmarshalJSON(data []byte) error {
	type configAlias Config
	aux := struct {
		*configAlias
		RawTFC       json.RawMessage `json:"tfc"`
		RawHealth    json.RawMessage `json:"health"`
		RawLifecycle json.RawMessage `json:"lifecycle"`
		RawFallback  json.RawMessage `json:"fallback_guard"`
	}{
		configAlias: (*configAlias)(c),
	}

	// Preserve existing embedded structs when sub-objects are supplied as partial overrides.
	savedTFC := c.TFC
	savedHealth := c.Health
	savedLifecycle := c.Lifecycle
	savedFallback := c.FallbackGuard

	// Strip embedded fields from the standard alias unmarshal pass when raw JSON
	// is present so string durations don't fail encoding/json's time.Duration int64 parser.
	var topMap map[string]json.RawMessage
	if err := json.Unmarshal(data, &topMap); err != nil {
		return err
	}
	rawTFC := topMap["tfc"]
	rawHealth := topMap["health"]
	rawLifecycle := topMap["lifecycle"]
	rawFallback := topMap["fallback_guard"]
	delete(topMap, "tfc")
	delete(topMap, "health")
	delete(topMap, "lifecycle")
	delete(topMap, "fallback_guard")

	stripped, err := json.Marshal(topMap)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(stripped, &aux); err != nil {
		return err
	}

	c.TFC = savedTFC
	c.Health = savedHealth
	c.Lifecycle = savedLifecycle
	c.FallbackGuard = savedFallback

	if len(rawTFC) > 0 && string(rawTFC) != "null" {
		if err := unmarshalTFCConfigJSON(rawTFC, &c.TFC); err != nil {
			return fmt.Errorf("config.tfc: %w", err)
		}
	}
	if len(rawHealth) > 0 && string(rawHealth) != "null" {
		if err := unmarshalHealthConfigJSON(rawHealth, &c.Health); err != nil {
			return fmt.Errorf("config.health: %w", err)
		}
	}
	if len(rawLifecycle) > 0 && string(rawLifecycle) != "null" {
		if err := unmarshalLifecycleConfigJSON(rawLifecycle, &c.Lifecycle); err != nil {
			return fmt.Errorf("config.lifecycle: %w", err)
		}
	}
	if len(rawFallback) > 0 && string(rawFallback) != "null" {
		if err := unmarshalFallbackGuardConfigJSON(rawFallback, &c.FallbackGuard); err != nil {
			return fmt.Errorf("config.fallback_guard: %w", err)
		}
	}
	return nil
}

func unmarshalTFCConfigJSON(raw json.RawMessage, dst *TFCConfig) error {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return err
	}
	var hasMaxBlock, hasBuckets, hasFixedBlockSize bool
	for k, v := range m {
		switch strings.ToLower(k) {
		case "profile":
			if s, ok := v.(string); ok {
				dst.Profile = s
			}
		case "max_block", "maxblock":
			if n, ok := asInt(v); ok {
				dst.MaxBlock = n
				hasMaxBlock = true
			}
		case "buckets":
			if sl, ok := asIntSlice(v); ok {
				dst.Buckets = sl
				hasBuckets = true
			}
		case "agg_window", "aggwindow":
			d, err := parseFlexibleDuration(v)
			if err != nil {
				return fmt.Errorf("agg_window: %w", err)
			}
			dst.AggWindow = d
		case "disable_gap_chaff", "disablegapchaff":
			if b, ok := v.(bool); ok {
				dst.DisableGapChaff = b
			}
		case "gap_chaff_min_blocks", "gapchaffminblocks":
			if n, ok := asInt(v); ok {
				dst.GapChaffMinBlocks = n
			}
		case "gap_chaff_max_blocks", "gapchaffmaxblocks":
			if n, ok := asInt(v); ok {
				dst.GapChaffMaxBlocks = n
			}
		case "gap_chaff_min_delay", "gapchaffmindelay":
			d, err := parseFlexibleDuration(v)
			if err != nil {
				return fmt.Errorf("gap_chaff_min_delay: %w", err)
			}
			dst.GapChaffMinDelay = d
		case "gap_chaff_max_delay", "gapchaffmaxdelay":
			d, err := parseFlexibleDuration(v)
			if err != nil {
				return fmt.Errorf("gap_chaff_max_delay: %w", err)
			}
			dst.GapChaffMaxDelay = d
		case "fixed_block_size", "fixedblocksize":
			if n, ok := asInt(v); ok {
				dst.FixedBlockSize = n
				hasFixedBlockSize = true
			}
		case "cbr_rates_bytes_per_sec", "cbrratesbytespersec":
			if sl, ok := asIntSlice(v); ok {
				dst.CBRRatesBytesPerSec = sl
			}
		case "cbr_initial_rate_index", "cbrinitialrateindex":
			if n, ok := asInt(v); ok {
				dst.CBRInitialRateIndex = n
			}
		case "cbr_step_interval_min", "cbrstepintervalmin":
			d, err := parseFlexibleDuration(v)
			if err != nil {
				return fmt.Errorf("cbr_step_interval_min: %w", err)
			}
			dst.CBRStepIntervalMin = d
		case "cbr_step_interval_max", "cbrstepintervalmax":
			d, err := parseFlexibleDuration(v)
			if err != nil {
				return fmt.Errorf("cbr_step_interval_max: %w", err)
			}
			dst.CBRStepIntervalMax = d
		case "queue_cap", "queuecap":
			if n, ok := asInt(v); ok {
				dst.QueueCap = n
			}
		case "mss_alignment", "mssalignment":
			if s, ok := v.(string); ok {
				dst.MSSAlignment = s
			}
		case "adaptive_gap_chaff", "adaptivegapchaff":
			if b, ok := v.(bool); ok {
				dst.AdaptiveGapChaff = b
			}
		case "bulk_expansion_target", "bulkexpansiontarget":
			if f, ok := v.(float64); ok {
				dst.BulkExpansionTarget = f
			}
		}
	}
	// Keep explicit partial overrides (e.g. max_block: 1360 without buckets) cleanly consistent
	// with DefaultTFCConfig defaults.
	if hasMaxBlock && !hasBuckets {
		dst.Buckets = nil
	}
	if hasMaxBlock && !hasFixedBlockSize {
		dst.FixedBlockSize = 0
	}
	if hasBuckets && !hasMaxBlock && len(dst.Buckets) > 0 {
		dst.MaxBlock = dst.Buckets[len(dst.Buckets)-1]
	}
	if hasFixedBlockSize && !hasMaxBlock && dst.FixedBlockSize > dst.MaxBlock {
		dst.MaxBlock = dst.FixedBlockSize
	}
	return nil
}

func unmarshalHealthConfigJSON(raw json.RawMessage, dst *HealthConfig) error {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return err
	}
	for k, v := range m {
		switch strings.ToLower(k) {
		case "active_tx_window", "activetxwindow":
			d, err := parseFlexibleDuration(v)
			if err != nil {
				return fmt.Errorf("active_tx_window: %w", err)
			}
			dst.ActiveTxWindow = d
		case "tx_silence_probe", "txsilenceprobe":
			d, err := parseFlexibleDuration(v)
			if err != nil {
				return fmt.Errorf("tx_silence_probe: %w", err)
			}
			dst.TxSilenceProbe = d
		case "pong_timeout", "pongtimeout":
			d, err := parseFlexibleDuration(v)
			if err != nil {
				return fmt.Errorf("pong_timeout: %w", err)
			}
			dst.PongTimeout = d
		case "max_missed_pongs", "maxmissedpongs":
			if n, ok := asInt(v); ok {
				dst.MaxMissedPongs = n
			}
		case "idle_keepalive_min", "idlekeepalivemin":
			d, err := parseFlexibleDuration(v)
			if err != nil {
				return fmt.Errorf("idle_keepalive_min: %w", err)
			}
			dst.IdleKeepaliveMin = d
		case "idle_keepalive_max", "idlekeepalivemax":
			d, err := parseFlexibleDuration(v)
			if err != nil {
				return fmt.Errorf("idle_keepalive_max: %w", err)
			}
			dst.IdleKeepaliveMax = d
		case "dormant_keepalive_min", "dormantkeepalivemin":
			d, err := parseFlexibleDuration(v)
			if err != nil {
				return fmt.Errorf("dormant_keepalive_min: %w", err)
			}
			dst.DormantKeepaliveMin = d
		case "dormant_keepalive_max", "dormantkeepalivemax":
			d, err := parseFlexibleDuration(v)
			if err != nil {
				return fmt.Errorf("dormant_keepalive_max: %w", err)
			}
			dst.DormantKeepaliveMax = d
		case "sojourn_degrade_ms", "sojourndegradems":
			if f, ok := v.(float64); ok {
				dst.SojournDegradeMs = f
			}
		case "sojourn_recover_ms", "sojournrecoverms":
			if f, ok := v.(float64); ok {
				dst.SojournRecoverMs = f
			}
		case "sojourn_window_size", "sojournwindowsize":
			if n, ok := asInt(v); ok {
				dst.SojournWindowSize = n
			}
		case "rtt_alpha", "rttalpha":
			if f, ok := v.(float64); ok {
				dst.RTTAlpha = f
			}
		case "rtt_probe_interval", "rttprobeinterval":
			d, err := parseFlexibleDuration(v)
			if err != nil {
				return fmt.Errorf("rtt_probe_interval: %w", err)
			}
			dst.RTTProbeInterval = d
		case "adaptive_pong_timeout", "adaptivepongtimeout":
			if b, ok := v.(bool); ok {
				dst.AdaptivePongTimeout = b
			}
		case "pong_timeout_min", "pongtimeoutmin":
			d, err := parseFlexibleDuration(v)
			if err != nil {
				return fmt.Errorf("pong_timeout_min: %w", err)
			}
			dst.PongTimeoutMin = d
		case "pong_timeout_max", "pongtimeoutmax":
			d, err := parseFlexibleDuration(v)
			if err != nil {
				return fmt.Errorf("pong_timeout_max: %w", err)
			}
			dst.PongTimeoutMax = d
		case "data_write_timeout", "datawritetimeout":
			d, err := parseFlexibleDuration(v)
			if err != nil {
				return fmt.Errorf("data_write_timeout: %w", err)
			}
			dst.DataWriteTimeout = d
		case "control_write_timeout", "controlwritetimeout":
			d, err := parseFlexibleDuration(v)
			if err != nil {
				return fmt.Errorf("control_write_timeout: %w", err)
			}
			dst.ControlWriteTimeout = d
		case "no_progress_timeout", "noprogresstimeout":
			d, err := parseFlexibleDuration(v)
			if err != nil {
				return fmt.Errorf("no_progress_timeout: %w", err)
			}
			dst.NoProgressTimeout = d
		case "soft_replace_after", "softreplaceafter":
			d, err := parseFlexibleDuration(v)
			if err != nil {
				return fmt.Errorf("soft_replace_after: %w", err)
			}
			dst.SoftReplaceAfter = d
		}
	}
	return nil
}

func unmarshalLifecycleConfigJSON(raw json.RawMessage, dst *LifecycleConfig) error {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return err
	}
	for k, v := range m {
		switch strings.ToLower(k) {
		case "lazy_dial_min", "lazydialmin":
			d, err := parseFlexibleDuration(v)
			if err != nil {
				return fmt.Errorf("lazy_dial_min: %w", err)
			}
			dst.LazyDialMin = d
		case "lazy_dial_max", "lazydialmax":
			d, err := parseFlexibleDuration(v)
			if err != nil {
				return fmt.Errorf("lazy_dial_max: %w", err)
			}
			dst.LazyDialMax = d
		case "wake_dial_min", "wakedialmin":
			d, err := parseFlexibleDuration(v)
			if err != nil {
				return fmt.Errorf("wake_dial_min: %w", err)
			}
			dst.WakeDialMin = d
		case "wake_dial_max", "wakedialmax":
			d, err := parseFlexibleDuration(v)
			if err != nil {
				return fmt.Errorf("wake_dial_max: %w", err)
			}
			dst.WakeDialMax = d
		case "roll_age_min", "rollagemin":
			d, err := parseFlexibleDuration(v)
			if err != nil {
				return fmt.Errorf("roll_age_min: %w", err)
			}
			dst.RollAgeMin = d
		case "roll_age_max", "rollagemax":
			d, err := parseFlexibleDuration(v)
			if err != nil {
				return fmt.Errorf("roll_age_max: %w", err)
			}
			dst.RollAgeMax = d
		case "roll_bytes_min", "rollbytesmin":
			if n, ok := asInt64(v); ok {
				dst.RollBytesMin = n
			}
		case "roll_bytes_max", "rollbytesmax":
			if n, ok := asInt64(v); ok {
				dst.RollBytesMax = n
			}
		case "dormant_mode", "dormantmode":
			if s, ok := v.(string); ok {
				dst.DormantMode = s
			}
		case "dormant_after", "dormantafter":
			d, err := parseFlexibleDuration(v)
			if err != nil {
				return fmt.Errorf("dormant_after: %w", err)
			}
			dst.DormantAfter = d
		case "dormant_keepalive_min", "dormantkeepalivemin":
			d, err := parseFlexibleDuration(v)
			if err != nil {
				return fmt.Errorf("dormant_keepalive_min: %w", err)
			}
			dst.DormantKeepaliveMin = d
		case "dormant_keepalive_max", "dormantkeepalivemax":
			d, err := parseFlexibleDuration(v)
			if err != nil {
				return fmt.Errorf("dormant_keepalive_max: %w", err)
			}
			dst.DormantKeepaliveMax = d
		}
	}
	return nil
}

func unmarshalFallbackGuardConfigJSON(raw json.RawMessage, dst *FallbackGuardConfig) error {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return err
	}
	for k, v := range m {
		switch strings.ToLower(k) {
		case "per_ip_rate":
			if f, ok := v.(float64); ok {
				dst.PerIPRate = f
			}
		case "per_ip_burst":
			if n, ok := asInt(v); ok {
				dst.PerIPBurst = n
			}
		case "disable_per_ip_rate_limit":
			if b, ok := v.(bool); ok {
				dst.DisablePerIPRateLimit = b
			}
		case "handshake_pool_cap":
			if n, ok := asInt(v); ok {
				dst.HandshakePoolCap = n
			}
		case "handshake_acquire_timeout":
			d, err := parseFlexibleDuration(v)
			if err != nil {
				return fmt.Errorf("handshake_acquire_timeout: %w", err)
			}
			dst.HandshakeAcquireTimeout = d
		case "mirror_cap":
			if n, ok := asInt(v); ok {
				dst.MirrorCap = n
			}
		case "phase1_max_duration":
			d, err := parseFlexibleDuration(v)
			if err != nil {
				return fmt.Errorf("phase1_max_duration: %w", err)
			}
			dst.Phase1MaxDuration = d
		case "phase1_max_bytes":
			if n, ok := asInt64(v); ok {
				dst.Phase1MaxBytes = n
			}
		case "max_bytes_per_conn":
			if n, ok := asInt64(v); ok {
				dst.MaxBytesPerConn = n
			}
		case "idle_timeout":
			d, err := parseFlexibleDuration(v)
			if err != nil {
				return fmt.Errorf("idle_timeout: %w", err)
			}
			dst.IdleTimeout = d
		case "hard_deadline":
			d, err := parseFlexibleDuration(v)
			if err != nil {
				return fmt.Errorf("hard_deadline: %w", err)
			}
			dst.HardDeadline = d
		case "dial_timeout":
			d, err := parseFlexibleDuration(v)
			if err != nil {
				return fmt.Errorf("dial_timeout: %w", err)
			}
			dst.DialTimeout = d
		}
	}
	return nil
}

func asInt(v any) (int, bool) {
	f, ok := v.(float64)
	if !ok {
		return 0, false
	}
	return int(f), true
}

func asInt64(v any) (int64, bool) {
	f, ok := v.(float64)
	if !ok {
		return 0, false
	}
	return int64(f), true
}

func asIntSlice(v any) ([]int, bool) {
	raw, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make([]int, 0, len(raw))
	for _, elem := range raw {
		f, ok := elem.(float64)
		if !ok {
			return nil, false
		}
		out = append(out, int(f))
	}
	return out, true
}

// NormalizeTransport normalizes transport identifiers (including legacy aliases).
func NormalizeTransport(raw string) (string, error) {
	t := strings.ToLower(strings.TrimSpace(raw))
	switch t {
	case "", FramerReality, TransportRealityStd:
		return TransportRealityStd, nil
	case TransportLowEntropy:
		return TransportLowEntropy, nil
	case TransportConnectIP:
		return TransportConnectIP, nil
	default:
		return "", fmt.Errorf("invalid transport %q: must be %q, %q, or %q",
			raw, TransportRealityStd, TransportLowEntropy, TransportConnectIP)
	}
}

// NormalizeAndValidate fills missing defaults and strictly validates all fields,
// rejecting placeholder or low-entropy secrets unconditionally.
func (c *Config) NormalizeAndValidate() error {
	c.Mode = strings.ToLower(strings.TrimSpace(c.Mode))
	if c.Mode != ModeClient && c.Mode != ModeServer {
		return fmt.Errorf("invalid mode %q: must be %q or %q", c.Mode, ModeClient, ModeServer)
	}

	rawTr := c.Transport
	if strings.TrimSpace(rawTr) == "" && strings.TrimSpace(c.Framer) != "" {
		rawTr = c.Framer
	}
	normTr, err := NormalizeTransport(rawTr)
	if err != nil {
		return err
	}
	c.Transport = normTr

	if c.ConnectIPPath == "" {
		c.ConnectIPPath = DefaultConnectIPPath
	}
	if c.RealityMaxTimeDiff <= 0 {
		c.RealityMaxTimeDiff = Duration(DefaultRealityMaxDiff)
	}

	if c.Mode == ModeServer {
		// Multi-listen normalization (backward compat with single Listen).
		cleaned := make([]string, 0, len(c.ListenAddrs)+1)
		for _, a := range c.ListenAddrs {
			if s := strings.TrimSpace(a); s != "" {
				cleaned = append(cleaned, s)
			}
		}
		if len(cleaned) == 0 && strings.TrimSpace(c.Listen) != "" {
			cleaned = append(cleaned, strings.TrimSpace(c.Listen))
		}
		if len(cleaned) == 0 {
			return errors.New("server mode requires at least one listen_addrs entry (or listen)")
		}
		c.ListenAddrs = cleaned
		c.Listen = cleaned[0]

		// Strictly validate multi-peer list (rejects placeholders, duplicates, invalid IPs).
		if len(c.Peers) == 0 {
			return errors.New("server mode requires at least one entry in peers")
		}
		if _, err := NewPeerStore(c.Peers); err != nil {
			return fmt.Errorf("server peers: %w", err)
		}

		if c.Transport == TransportRealityStd {
			if _, err := ParseX25519Key("reality_private_key", c.RealityPrivateKey); err != nil {
				return err
			}
			c.RealityDest = strings.TrimSpace(c.RealityDest)
			if c.RealityDest == "" {
				return errors.New("server reality-std mode requires reality_dest")
			}
			names := make([]string, 0, len(c.RealityServerNames)+1)
			for _, n := range c.RealityServerNames {
				if s := strings.TrimSpace(n); s != "" {
					names = append(names, s)
				}
			}
			if len(names) == 0 && strings.TrimSpace(c.RealityServerName) != "" {
				names = append(names, strings.TrimSpace(c.RealityServerName))
			}
			if len(names) == 0 {
				return errors.New("server reality-std mode requires reality_server_names")
			}
			c.RealityServerNames = names
		}
	} else {
		// Client mode validation.
		c.PeerID = strings.TrimSpace(c.PeerID)
		if c.PeerID == "" || len(c.PeerID) > 64 {
			return errors.New("client mode requires peer_id (1..64 chars)")
		}
		if _, err := ParseTokenHex(c.TokenHex); err != nil {
			return fmt.Errorf("client token_hex: %w", err)
		}

		if len(c.Entries) == 0 && strings.TrimSpace(c.Server) != "" {
			c.Entries = []EntryConfig{{
				Name:       "primary",
				Addr:       strings.TrimSpace(c.Server),
				Transport:  c.Transport,
				Priority:   1,
				ServerName: firstNonEmpty(c.RealityServerName, c.TLSServerName),
				PublicKey:  c.RealityPublicKey,
				ShortID:    c.RealityShortID,
			}}
		}
		if len(c.Entries) == 0 {
			return errors.New("client mode requires at least one entry in entries (or server)")
		}

		for i := range c.Entries {
			e := &c.Entries[i]
			e.Addr = strings.TrimSpace(e.Addr)
			if e.Addr == "" {
				return fmt.Errorf("entries[%d]: addr is required", i)
			}
			if strings.TrimSpace(e.Name) == "" {
				e.Name = fmt.Sprintf("entry-%d", i)
			}
			if e.Priority <= 0 {
				e.Priority = i + 1
			}
			entryTr := e.Transport
			if strings.TrimSpace(entryTr) == "" {
				entryTr = c.Transport
			}
			normEntryTr, err := NormalizeTransport(entryTr)
			if err != nil {
				return fmt.Errorf("entries[%d]: %w", i, err)
			}
			e.Transport = normEntryTr

			if strings.TrimSpace(e.ShortID) == "" {
				e.ShortID = c.RealityShortID
			}
			if strings.TrimSpace(e.PublicKey) == "" {
				e.PublicKey = c.RealityPublicKey
			}
			if strings.TrimSpace(e.ServerName) == "" {
				if normEntryTr == TransportConnectIP {
					e.ServerName = firstNonEmpty(c.TLSServerName, c.RealityServerName)
				} else {
					e.ServerName = firstNonEmpty(c.RealityServerName, c.TLSServerName)
				}
			}

			switch normEntryTr {
			case TransportRealityStd:
				if _, err := ParseX25519Key(fmt.Sprintf("entries[%d].public_key", i), e.PublicKey); err != nil {
					return err
				}
				if _, err := ParseShortIDHex(e.ShortID); err != nil {
					return fmt.Errorf("entries[%d].short_id: %w", i, err)
				}
				if strings.TrimSpace(e.ServerName) == "" {
					return fmt.Errorf("entries[%d]: reality-std requires server_name", i)
				}
			case TransportLowEntropy:
				if _, err := ParseShortIDHex(e.ShortID); err != nil {
					return fmt.Errorf("entries[%d].short_id: %w", i, err)
				}
			case TransportConnectIP:
				// TokenHex already validated above.
			}
		}

		if err := c.EntryFailover.NormalizeAndValidate(); err != nil {
			return err
		}
	}

	if err := c.normalizeLayout(); err != nil {
		return err
	}
	if c.TunName == "" {
		c.TunName = DefaultTunName
	}
	if c.TunMTU <= 0 {
		c.TunMTU = DefaultTunMTU
	}
	if c.TunMTU < 576 || c.TunMTU > 9000 {
		return fmt.Errorf("tun_mtu %d out of range [576..9000]", c.TunMTU)
	}
	if c.Lanes <= 0 {
		c.Lanes = DefaultLanes
	}
	maxLanes := maxLayoutLanesV1
	if c.layout != nil && c.layout.Version == LayoutVersionV2 {
		maxLanes = MaxLayoutLanesV13
	}
	if c.Lanes < 1 || c.Lanes > maxLanes {
		return fmt.Errorf("lanes %d out of range [1..%d]", c.Lanes, maxLanes)
	}
	if c.BulkQueueCap <= 0 {
		c.BulkQueueCap = DefaultBulkQueueCap
	}
	if c.BulkECNThreshold <= 0 {
		c.BulkECNThreshold = c.BulkQueueCap / 2
		if c.BulkECNThreshold <= 0 {
			c.BulkECNThreshold = 1
		}
	}
	if c.BulkECNThreshold > c.BulkQueueCap {
		c.BulkECNThreshold = c.BulkQueueCap
	}
	if c.ExpressQueueCap <= 0 {
		c.ExpressQueueCap = DefaultExpressQueueCap
	}
	if c.NotsentLowat <= 0 {
		c.NotsentLowat = DefaultNotsentLowat
	}
	if c.BulkCC == "" {
		c.BulkCC = DefaultBulkCC
	}
	if c.BrutalCwndGain == 0 {
		c.BrutalCwndGain = DefaultBrutalCwndGain
	}

	if err := c.TFC.NormalizeAndValidate(); err != nil {
		return err
	}
	if err := c.Lifecycle.NormalizeAndValidate(); err != nil {
		return err
	}
	// Keep Health dormant keepalive synchronized with Lifecycle when Health used defaults.
	if c.Health.DormantKeepaliveMin == 0 {
		c.Health.DormantKeepaliveMin = c.Lifecycle.DormantKeepaliveMin
	}
	if c.Health.DormantKeepaliveMax == 0 {
		c.Health.DormantKeepaliveMax = c.Lifecycle.DormantKeepaliveMax
	}
	if err := c.Health.NormalizeAndValidate(); err != nil {
		return err
	}
	if err := c.TCPMetrics.NormalizeAndValidate(); err != nil {
		return err
	}
	if err := c.FlowSchedule.NormalizeAndValidate(); err != nil {
		return err
	}
	if err := c.LaneScaling.NormalizeAndValidate(); err != nil {
		return err
	}
	c.FallbackGuard.normalize()

	if c.DrainIdle <= 0 {
		c.DrainIdle = Duration(DefaultDrainIdle)
	}
	if c.DrainMax <= 0 {
		c.DrainMax = Duration(DefaultDrainMax)
	}
	if c.StatsFile == "" {
		c.StatsFile = DefaultStatsFile
	}
	if c.DialTimeout <= 0 {
		c.DialTimeout = Duration(DefaultDialTimeout)
	}
	if c.HandshakeTimeout <= 0 {
		c.HandshakeTimeout = Duration(DefaultHandshakeTimeout)
	}
	if c.LowEntropySplitDelay <= 0 {
		c.LowEntropySplitDelay = Duration(DefaultLowEntropySplit)
	}
	if c.HandshakeCoherentBytes < 0 {
		return fmt.Errorf("handshake_coherent_bytes %d must be >= 0", c.HandshakeCoherentBytes)
	}
	if c.HandshakeCoherentBytes == 0 {
		c.HandshakeCoherentBytes = DefaultHandshakeCoherentBytes
	}
	if c.HandshakeCoherentTTL < 0 {
		return fmt.Errorf("handshake_coherent_ttl %v must be >= 0", c.HandshakeCoherentTTL.Duration())
	}
	if c.HandshakeCoherentTTL == 0 {
		c.HandshakeCoherentTTL = Duration(DefaultHandshakeCoherentTTL)
	}
	return nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}
