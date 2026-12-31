package directl3

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// Stats uses atomic counters and snapshots the per-listener maps under stageMu.
type Stats struct {
	CommonFailure       atomic.Bool
	stageMu             sync.Mutex
	failures            map[string]uint64
	listeners           map[string]ListenerStats
	reconnectReasons    map[string]uint64
	framingErrorReasons map[string]uint64

	StartTime time.Time

	ActiveLanes         atomic.Int64
	TxPackets           atomic.Uint64
	TxBytes             atomic.Uint64
	RxPackets           atomic.Uint64
	RxBytes             atomic.Uint64
	Lane0TxPackets      atomic.Uint64
	BulkTxPackets       atomic.Uint64
	DualCandidates      atomic.Uint64
	DualCopiesSent      atomic.Uint64
	DedupHits           atomic.Uint64
	StaleSessionDrops   atomic.Uint64
	Lane0Drops          atomic.Uint64
	BulkDrops           atomic.Uint64
	FragmentChainDrops  atomic.Uint64
	NoHealthyConnDrops  atomic.Uint64
	SpoofDrops          atomic.Uint64
	UnknownDstDrops     atomic.Uint64
	ECTPacketsSeen      atomic.Uint64
	ECNMarked           atomic.Uint64
	LaneRolls           atomic.Uint64
	LaneReconnects      atomic.Uint64
	BlackholeDetections atomic.Uint64
	ProbeEOF            atomic.Uint64
	InvalidPathFrames   atomic.Uint64
	PathConflicts       atomic.Uint64
	FramingErrors       atomic.Uint64

	// DirectL3 v1.3 Phase 1 additive telemetry counters.
	SpoofNonIPv4            atomic.Uint64
	SpoofInvalidIHL         atomic.Uint64
	SpoofSrcMismatch        atomic.Uint64
	SpoofICMPSrcMismatch    atomic.Uint64
	UniqueIPDrops           atomic.Uint64
	DupCopyDrops            atomic.Uint64
	FlowMigrations          atomic.Uint64
	EmergencyMigrations     atomic.Uint64
	SoftReplacements        atomic.Uint64
	WriteTimeouts           atomic.Uint64
	ACKPriorityPackets      atomic.Uint64
	AlignedBlocks           atomic.Uint64
	OversizePreservedBlocks atomic.Uint64
	FragmentedIPPackets     atomic.Uint64
	PaddingBytes            atomic.Uint64
	GapChaffBytes           atomic.Uint64
	GapSuppressedCongestion atomic.Uint64
	GapSuppressedLoss       atomic.Uint64
	GapSuppressedBudget     atomic.Uint64

	// DirectL3 v1.3 Phase 2 control-plane, probing, advisory & MBB recovery counters.
	TelemetryFramesSent     atomic.Uint64
	TelemetryFramesRecv     atomic.Uint64
	CapacityProbesRun       atomic.Uint64
	CapacityProbesPassed    atomic.Uint64
	CapacityProbesRejected  atomic.Uint64
	LaneAdvisoriesSent      atomic.Uint64
	LaneAdvisoriesRecv      atomic.Uint64
	ReplaceServerPublished  atomic.Uint64
	ReplaceClientConfirmed  atomic.Uint64
	ReplaceRecoveryRequired atomic.Uint64
}

// LaneStatsSnapshot holds per-lane live telemetry and health state.
type LaneStatsSnapshot struct {
	LatePongs           uint64  `json:"late_pongs"`
	WriteBlockedMs      float64 `json:"write_blocked_ms"`
	PendingPayloadBytes int64   `json:"pending_payload_bytes"`
	LaneID              int     `json:"lane_id"`
	State               string  `json:"state"`
	RTTMs               float64 `json:"rtt_ms"`
	LastRxAgeMs         int64   `json:"last_rx_age_ms"`
	TxBytes             int64   `json:"tx_bytes"`
	RxBytes             int64   `json:"rx_bytes"`
	SojournP95Ms        float64 `json:"sojourn_p95_ms"`
	MissedPongs         int     `json:"missed_pongs"`
	PingsSent           uint64  `json:"pings_sent"`
	PongsReceived       uint64  `json:"pongs_received"`
	BlackholeCount      uint64  `json:"blackhole_count"`

	// DirectL3 v1.3 Phase 1 additive per-lane TCP_INFO & socket telemetry.
	ConnInstanceID  uint64  `json:"conn_instance_id,omitempty"`
	OuterMSS        uint32  `json:"outer_mss,omitempty"`
	TCPInfoValid    bool    `json:"tcp_info_valid,omitempty"`
	RetransRatio    float64 `json:"retrans_ratio,omitempty"`
	AckRateBps      float64 `json:"ack_rate_bps,omitempty"`
	DeliveryRateBps float64 `json:"delivery_rate_bps,omitempty"`
	NotsentBytes    uint32  `json:"notsent_bytes,omitempty"`
	KernelQueueMs   float64 `json:"kernel_queue_ms,omitempty"`
	Stalled         bool    `json:"stalled,omitempty"`
	Congested       bool    `json:"congested,omitempty"`
	ActualCC        string  `json:"actual_cc,omitempty"`
}

// PopulateLaneMetrics copies v1.3 per-connection telemetry onto dst.
func PopulateLaneMetrics(dst *LaneStatsSnapshot, connInstanceID uint64, m *LaneMetrics, actualCC string) {
	if dst == nil {
		return
	}
	dst.ConnInstanceID = connInstanceID
	dst.ActualCC = actualCC
	if m == nil {
		return
	}
	dst.OuterMSS = m.Sample.MSS
	dst.TCPInfoValid = m.Sample.Valid
	dst.RetransRatio = m.RetransRatio
	dst.AckRateBps = m.AckRateBps
	dst.DeliveryRateBps = m.DeliveryRateBps
	dst.NotsentBytes = m.Sample.NotsentBytes
	dst.KernelQueueMs = float64(m.KernelQueueDelay) / float64(time.Millisecond)
	dst.Stalled = m.Stalled
	dst.Congested = m.Congested
}

// PeerStatsSnapshot holds per-peer isolated server data-plane statistics.
type PeerStatsSnapshot struct {
	PeerID             string              `json:"peer_id"`
	AssignedIP         string              `json:"assigned_ip"`
	Revoked            bool                `json:"revoked"`
	ActiveLanes        int64               `json:"active_lanes"`
	SessionID          uint64              `json:"session_id"`
	TxPackets          uint64              `json:"tx_packets"`
	TxBytes            uint64              `json:"tx_bytes"`
	RxPackets          uint64              `json:"rx_packets"`
	RxBytes            uint64              `json:"rx_bytes"`
	DualCandidates     uint64              `json:"dual_candidates"`
	DualCopiesSent     uint64              `json:"dual_copies_sent"`
	DedupHits          uint64              `json:"dedup_hits"`
	StaleSessionDrops  uint64              `json:"stale_session_drops"`
	SpoofDrops         uint64              `json:"spoof_drops"`
	Lane0Drops         uint64              `json:"lane0_drops"`
	BulkDrops          uint64              `json:"bulk_drops"`
	NoHealthyConnDrops uint64              `json:"no_healthy_conn_drops"`
	ECTPacketsSeen     uint64              `json:"ect_packets_seen"`
	ECNMarked          uint64              `json:"ecn_marked"`
	TFCPayloadBytes    uint64              `json:"tfc_payload_bytes"`
	TFCChaffBytes      uint64              `json:"tfc_chaff_bytes"`
	TFCExpansionRatio  float64             `json:"tfc_expansion_ratio"`
	Lanes              []LaneStatsSnapshot `json:"lanes,omitempty"`

	// DirectL3 v1.3 Phase 1 additive per-peer telemetry.
	SpoofNonIPv4            uint64 `json:"spoof_non_ipv4,omitempty"`
	SpoofInvalidIHL         uint64 `json:"spoof_invalid_ihl,omitempty"`
	SpoofSrcMismatch        uint64 `json:"spoof_src_mismatch,omitempty"`
	SpoofICMPSrcMismatch    uint64 `json:"spoof_icmp_src_mismatch,omitempty"`
	UniqueIPDrops           uint64 `json:"unique_ip_drops,omitempty"`
	DupCopyDrops            uint64 `json:"dup_copy_drops,omitempty"`
	FlowMigrations          uint64 `json:"flow_migrations,omitempty"`
	EmergencyMigrations     uint64 `json:"emergency_migrations,omitempty"`
	ACKPriorityPackets      uint64 `json:"ack_priority_packets,omitempty"`
	AlignedBlocks           uint64 `json:"aligned_blocks,omitempty"`
	OversizePreservedBlocks uint64 `json:"oversize_preserved_blocks,omitempty"`
	FragmentedIPPackets     uint64 `json:"fragmented_ip_packets,omitempty"`
	PaddingBytes            uint64 `json:"padding_bytes,omitempty"`
	GapChaffBytes           uint64 `json:"gap_chaff_bytes,omitempty"`
	GapSuppressedCongestion uint64 `json:"gap_suppressed_congestion,omitempty"`
	GapSuppressedLoss       uint64 `json:"gap_suppressed_loss,omitempty"`
	GapSuppressedBudget     uint64 `json:"gap_suppressed_budget,omitempty"`

	// DirectL3 v1.3 Phase 2 per-peer negotiated state.
	ActiveLayoutVersion uint8  `json:"active_layout_version,omitempty"`
	NegotiatedFeatures  uint32 `json:"negotiated_features,omitempty"`
}

// StatsSnapshot is the full JSON-serializable snapshot of DirectL3 v1.0 runtime metrics.
type StatsSnapshot struct {
	CommonFailure bool                     `json:"common_failure"`
	StageFailures map[string]uint64        `json:"stage_failures,omitempty"`
	Listeners     map[string]ListenerStats `json:"listeners,omitempty"`

	Timestamp           string                   `json:"timestamp"`
	UptimeSeconds       int64                    `json:"uptime_seconds"`
	Mode                string                   `json:"mode"`
	Transport           string                   `json:"transport"`
	ActiveLanes         int64                    `json:"active_lanes"`
	ConfiguredLanes     int                      `json:"configured_lanes"`
	TxPackets           uint64                   `json:"tx_packets"`
	TxBytes             uint64                   `json:"tx_bytes"`
	RxPackets           uint64                   `json:"rx_packets"`
	RxBytes             uint64                   `json:"rx_bytes"`
	Lane0TxPackets      uint64                   `json:"lane0_tx_packets"`
	BulkTxPackets       uint64                   `json:"bulk_tx_packets"`
	DualCandidates      uint64                   `json:"dual_candidates"`
	DualCopiesSent      uint64                   `json:"dual_copies_sent"`
	DedupHits           uint64                   `json:"dedup_hits"`
	StaleSessionDrops   uint64                   `json:"stale_session_drops"`
	Lane0Drops          uint64                   `json:"lane0_drops"`
	BulkDrops           uint64                   `json:"bulk_drops"`
	FragmentChainDrops  uint64                   `json:"fragment_chain_drops"`
	NoHealthyConnDrops  uint64                   `json:"no_healthy_conn_drops"`
	SpoofDrops          uint64                   `json:"spoof_drops"`
	UnknownDstDrops     uint64                   `json:"unknown_dst_drops"`
	ECTPacketsSeen      uint64                   `json:"ect_packets_seen"`
	ECNMarked           uint64                   `json:"ecn_marked"`
	QueueSojournP95Ms   float64                  `json:"queue_sojourn_p95_ms"`
	TFCPayloadBytes     uint64                   `json:"tfc_payload_bytes"`
	TFCChaffBytes       uint64                   `json:"tfc_chaff_bytes"`
	TFCControlBytes     uint64                   `json:"tfc_control_bytes"`
	TFCHeaderBytes      uint64                   `json:"tfc_header_bytes"`
	TFCExpansionRatio   float64                  `json:"tfc_expansion_ratio"`
	DormantActive       bool                     `json:"dormant_active"`
	CurrentEntry        string                   `json:"current_entry,omitempty"`
	EntrySwitches       uint64                   `json:"entry_switches"`
	LaneRolls           uint64                   `json:"lane_rolls"`
	LaneReconnects      uint64                   `json:"lane_reconnects"`
	BlackholeDetections uint64                   `json:"blackhole_detections"`
	ProbeEOF            uint64                   `json:"probe_eof"`
	LatePongs           uint64                   `json:"late_pongs"`
	InvalidPathFrames   uint64                   `json:"invalid_path_frames"`
	PathConflicts       uint64                   `json:"path_conflicts"`
	FramingErrors       uint64                   `json:"framing_errors"`
	FallbackMetrics     *FallbackMetricsSnapshot `json:"fallback_metrics,omitempty"`
	Lanes               []LaneStatsSnapshot      `json:"lanes,omitempty"`
	Peers               []PeerStatsSnapshot      `json:"peers,omitempty"`

	// DirectL3 v1.3 Phase 1 additive telemetry & attribution fields.
	ReconnectReasons        map[string]uint64 `json:"reconnect_reasons,omitempty"`
	FramingErrorReasons     map[string]uint64 `json:"framing_error_reasons,omitempty"`
	SpoofNonIPv4            uint64            `json:"spoof_non_ipv4,omitempty"`
	SpoofInvalidIHL         uint64            `json:"spoof_invalid_ihl,omitempty"`
	SpoofSrcMismatch        uint64            `json:"spoof_src_mismatch,omitempty"`
	SpoofICMPSrcMismatch    uint64            `json:"spoof_icmp_src_mismatch,omitempty"`
	UniqueIPDrops           uint64            `json:"unique_ip_drops,omitempty"`
	DupCopyDrops            uint64            `json:"dup_copy_drops,omitempty"`
	FlowMigrations          uint64            `json:"flow_migrations,omitempty"`
	EmergencyMigrations     uint64            `json:"emergency_migrations,omitempty"`
	SoftReplacements        uint64            `json:"soft_replacements,omitempty"`
	WriteTimeouts           uint64            `json:"write_timeouts,omitempty"`
	ACKPriorityPackets      uint64            `json:"ack_priority_packets,omitempty"`
	AlignedBlocks           uint64            `json:"aligned_blocks,omitempty"`
	OversizePreservedBlocks uint64            `json:"oversize_preserved_blocks,omitempty"`
	FragmentedIPPackets     uint64            `json:"fragmented_ip_packets,omitempty"`
	PaddingBytes            uint64            `json:"padding_bytes,omitempty"`
	GapChaffBytes           uint64            `json:"gap_chaff_bytes,omitempty"`
	GapSuppressedCongestion uint64            `json:"gap_suppressed_congestion,omitempty"`
	GapSuppressedLoss       uint64            `json:"gap_suppressed_loss,omitempty"`
	GapSuppressedBudget     uint64            `json:"gap_suppressed_budget,omitempty"`

	// DirectL3 v1.3 Phase 2 layout scaling, negotiated features & control-plane metrics.
	ActiveLayoutVersion     uint8  `json:"active_layout_version,omitempty"`
	SteadyLaneTarget        int    `json:"steady_lane_target,omitempty"`
	HotPathID               uint8  `json:"hot_path_id,omitempty"`
	NegotiatedFeatures      uint32 `json:"negotiated_features,omitempty"`
	TelemetryFramesSent     uint64 `json:"telemetry_frames_sent,omitempty"`
	TelemetryFramesRecv     uint64 `json:"telemetry_frames_recv,omitempty"`
	CapacityProbesRun       uint64 `json:"capacity_probes_run,omitempty"`
	CapacityProbesPassed    uint64 `json:"capacity_probes_passed,omitempty"`
	CapacityProbesRejected  uint64 `json:"capacity_probes_rejected,omitempty"`
	LaneAdvisoriesSent      uint64 `json:"lane_advisories_sent,omitempty"`
	LaneAdvisoriesRecv      uint64 `json:"lane_advisories_recv,omitempty"`
	ReplaceServerPublished  uint64 `json:"replace_server_published,omitempty"`
	ReplaceClientConfirmed  uint64 `json:"replace_client_confirmed,omitempty"`
	ReplaceRecoveryRequired uint64 `json:"replace_recovery_required,omitempty"`
}

// Canonical Phase 1 disconnect and framing error reason keys.
const (
	ReconnectReasonBlackhole      = "blackhole"
	ReconnectReasonPeerClose      = "peer_close"
	ReconnectReasonTCPReset       = "tcp_reset"
	ReconnectReasonTLSRead        = "tls_read"
	ReconnectReasonWriteTimeout   = "write_timeout"
	ReconnectReasonReadTimeout    = "read_timeout"
	ReconnectReasonProtocolDecode = "protocol_decode"
	ReconnectReasonPathSwitch     = "path_switch"
	ReconnectReasonMBBFailure     = "mbb_failure"
	ReconnectReasonSoftReplace    = "soft_replace"
	ReconnectReasonLifecycleRoll  = "lifecycle_roll"
	ReconnectReasonOther          = "other"

	FramingErrorReasonEOF     = "eof"
	FramingErrorReasonReset   = "tcp_reset"
	FramingErrorReasonTimeout = "timeout"
	FramingErrorReasonTLS     = "tls_error"
	FramingErrorReasonDecode  = "decode_error"
	FramingErrorReasonAuth    = "auth_error"
	FramingErrorReasonOther   = "other"
)

// RecordReconnectReason increments the categorized reconnect reason counter.
// Callers still own incrementing LaneReconnects so existing accounting is never double-counted.
func (s *Stats) RecordReconnectReason(reason string) {
	if reason == "" {
		reason = ReconnectReasonOther
	}
	s.stageMu.Lock()
	if s.reconnectReasons == nil {
		s.reconnectReasons = make(map[string]uint64)
	}
	s.reconnectReasons[reason]++
	s.stageMu.Unlock()
}

// RecordFramingErrorReason increments the categorized framing error reason counter.
// Callers still own incrementing FramingErrors so existing accounting is never double-counted.
func (s *Stats) RecordFramingErrorReason(reason string) {
	if reason == "" {
		reason = FramingErrorReasonOther
	}
	s.stageMu.Lock()
	if s.framingErrorReasons == nil {
		s.framingErrorReasons = make(map[string]uint64)
	}
	s.framingErrorReasons[reason]++
	s.stageMu.Unlock()
}

// NewStats creates an initialized Stats struct.
func NewStats() *Stats {
	return &Stats{StartTime: time.Now()}
}

// BaseSnapshot returns an atomic snapshot of the core counter fields.
func (s *Stats) BaseSnapshot(mode, transport string, configuredLanes int) StatsSnapshot {
	now := time.Now()
	s.stageMu.Lock()
	listeners := maps.Clone(s.listeners)
	for addr, l := range listeners {
		l.StageFailures = maps.Clone(l.StageFailures)
		listeners[addr] = l
	}
	failures := maps.Clone(s.failures)
	reconnectReasons := maps.Clone(s.reconnectReasons)
	framingErrorReasons := maps.Clone(s.framingErrorReasons)
	s.stageMu.Unlock()
	return StatsSnapshot{
		CommonFailure:           s.CommonFailure.Load(),
		Listeners:               listeners,
		StageFailures:           failures,
		Timestamp:               now.UTC().Format(time.RFC3339),
		UptimeSeconds:           int64(now.Sub(s.StartTime).Seconds()),
		Mode:                    mode,
		Transport:               transport,
		ActiveLanes:             s.ActiveLanes.Load(),
		ConfiguredLanes:         configuredLanes,
		TxPackets:               s.TxPackets.Load(),
		TxBytes:                 s.TxBytes.Load(),
		RxPackets:               s.RxPackets.Load(),
		RxBytes:                 s.RxBytes.Load(),
		Lane0TxPackets:          s.Lane0TxPackets.Load(),
		BulkTxPackets:           s.BulkTxPackets.Load(),
		DualCandidates:          s.DualCandidates.Load(),
		DualCopiesSent:          s.DualCopiesSent.Load(),
		DedupHits:               s.DedupHits.Load(),
		StaleSessionDrops:       s.StaleSessionDrops.Load(),
		Lane0Drops:              s.Lane0Drops.Load(),
		BulkDrops:               s.BulkDrops.Load(),
		NoHealthyConnDrops:      s.NoHealthyConnDrops.Load(),
		FragmentChainDrops:      s.FragmentChainDrops.Load(),
		SpoofDrops:              s.SpoofDrops.Load(),
		UnknownDstDrops:         s.UnknownDstDrops.Load(),
		ECTPacketsSeen:          s.ECTPacketsSeen.Load(),
		ECNMarked:               s.ECNMarked.Load(),
		LaneRolls:               s.LaneRolls.Load(),
		LaneReconnects:          s.LaneReconnects.Load(),
		BlackholeDetections:     s.BlackholeDetections.Load(),
		ProbeEOF:                s.ProbeEOF.Load(),
		InvalidPathFrames:       s.InvalidPathFrames.Load(),
		PathConflicts:           s.PathConflicts.Load(),
		FramingErrors:           s.FramingErrors.Load(),
		ReconnectReasons:        reconnectReasons,
		FramingErrorReasons:     framingErrorReasons,
		SpoofNonIPv4:            s.SpoofNonIPv4.Load(),
		SpoofInvalidIHL:         s.SpoofInvalidIHL.Load(),
		SpoofSrcMismatch:        s.SpoofSrcMismatch.Load(),
		SpoofICMPSrcMismatch:    s.SpoofICMPSrcMismatch.Load(),
		UniqueIPDrops:           s.UniqueIPDrops.Load(),
		DupCopyDrops:            s.DupCopyDrops.Load(),
		FlowMigrations:          s.FlowMigrations.Load(),
		EmergencyMigrations:     s.EmergencyMigrations.Load(),
		SoftReplacements:        s.SoftReplacements.Load(),
		WriteTimeouts:           s.WriteTimeouts.Load(),
		ACKPriorityPackets:      s.ACKPriorityPackets.Load(),
		AlignedBlocks:           s.AlignedBlocks.Load(),
		OversizePreservedBlocks: s.OversizePreservedBlocks.Load(),
		FragmentedIPPackets:     s.FragmentedIPPackets.Load(),
		PaddingBytes:            s.PaddingBytes.Load(),
		GapChaffBytes:           s.GapChaffBytes.Load(),
		GapSuppressedCongestion: s.GapSuppressedCongestion.Load(),
		GapSuppressedLoss:       s.GapSuppressedLoss.Load(),
		GapSuppressedBudget:     s.GapSuppressedBudget.Load(),
		TelemetryFramesSent:     s.TelemetryFramesSent.Load(),
		TelemetryFramesRecv:     s.TelemetryFramesRecv.Load(),
		CapacityProbesRun:       s.CapacityProbesRun.Load(),
		CapacityProbesPassed:    s.CapacityProbesPassed.Load(),
		CapacityProbesRejected:  s.CapacityProbesRejected.Load(),
		LaneAdvisoriesSent:      s.LaneAdvisoriesSent.Load(),
		LaneAdvisoriesRecv:      s.LaneAdvisoriesRecv.Load(),
		ReplaceServerPublished:  s.ReplaceServerPublished.Load(),
		ReplaceClientConfirmed:  s.ReplaceClientConfirmed.Load(),
		ReplaceRecoveryRequired: s.ReplaceRecoveryRequired.Load(),
	}
}

// Summary returns the backward-compatible compact one-line metrics summary.
func (sn StatsSnapshot) Summary() string {
	return sn.FormatLine()
}

// FormatLine formats a compact one-line summary for periodic logs.
func (sn StatsSnapshot) FormatLine() string {
	return fmt.Sprintf(
		"stats mode=%s transport=%s lanes=%d/%d tx=%dpkts/%dB rx=%dpkts/%dB dual=%d/%d dedup=%d stale=%d drops(l0=%d,bulk=%d,noconn=%d,spoof=%d,unkdst=%d) ect=%d ecn=%d p95=%.1fms tfc(pay=%d,chaff=%d,exp=%.2fx) dormant=%t entry=%s switches=%d rolls=%d reconnects=%d blackholes=%d common_failure=%t stage_failures=%v",
		sn.Mode, sn.Transport, sn.ActiveLanes, sn.ConfiguredLanes,
		sn.TxPackets, sn.TxBytes, sn.RxPackets, sn.RxBytes,
		sn.DualCandidates, sn.DualCopiesSent, sn.DedupHits, sn.StaleSessionDrops,
		sn.Lane0Drops, sn.BulkDrops, sn.NoHealthyConnDrops, sn.SpoofDrops, sn.UnknownDstDrops,
		sn.ECTPacketsSeen, sn.ECNMarked, sn.QueueSojournP95Ms,
		sn.TFCPayloadBytes, sn.TFCChaffBytes, sn.TFCExpansionRatio,
		sn.DormantActive, sn.CurrentEntry, sn.EntrySwitches,
		sn.LaneRolls, sn.LaneReconnects, sn.BlackholeDetections, sn.CommonFailure, sn.StageFailures,
	)
}

// WriteJSON atomically writes the snapshot to path via temp file + rename.
func (sn StatsSnapshot) WriteJSON(path string) error {
	data, err := json.MarshalIndent(sn, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp := fmt.Sprintf("%s.tmp.%d", path, os.Getpid())
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

const (
	StageTCPDial          = "TCP Dial"
	StageTLSHandshake     = "TLS Handshake"
	StagePeerAuth         = "PeerAuth"
	StageLaneWrite        = "LaneInit Write"
	StageCapability       = "Capability"
	StageDirectedPong     = "Directed Pong"
	StagePreAuth          = "PreAuth"
	StageDestDial         = "Dest Dial"
	StageRealityHandshake = "REALITY Handshake"
	StageLaneValidate     = "LaneInit Validate"
	StagePathCommit       = "Path Commit"
)

type StageError struct {
	Stage string
	Err   error
}

func (e *StageError) Error() string { return e.Stage + ": " + e.Err.Error() }
func (e *StageError) Unwrap() error { return e.Err }
func errorStage(err error, fallback string) string {
	var se *StageError
	if errors.As(err, &se) {
		return se.Stage
	}
	return fallback
}

type ListenerStats struct {
	HandshakeSuccess uint64            `json:"handshake_success"`
	HandshakeFailure uint64            `json:"handshake_failure"`
	PreAuthRejected  uint64            `json:"pre_auth_rejected"`
	StageFailures    map[string]uint64 `json:"stage_failures,omitempty"`
}

// Transport admission is counted once, independently of later lane validation.
func (s *Stats) recordStage(addr, stage string, handshake bool) {
	s.stageMu.Lock()
	defer s.stageMu.Unlock()
	if stage != "" {
		if s.failures == nil {
			s.failures = make(map[string]uint64)
		}
		s.failures[stage]++
	}
	if addr == "" {
		return
	}
	if s.listeners == nil {
		s.listeners = make(map[string]ListenerStats)
	}
	// A wildcard listener may accept many destination IP aliases.
	// Preserve the raw local address for a unique endpoint, and aggregate
	// by port as soon as that port is observed on multiple addresses.
	if _, exists := s.listeners[addr]; !exists {
		if port := listenPort(addr); port != 0 {
			for prev, counts := range s.listeners {
				if listenPort(prev) == port {
					addr = fmt.Sprintf(":%d", port)
					delete(s.listeners, prev)
					s.listeners[addr] = counts
					break
				}
			}
		}
	}
	l := s.listeners[addr]
	if handshake {
		if stage == "" {
			l.HandshakeSuccess++
		} else {
			l.HandshakeFailure++
		}
		if stage == StagePreAuth {
			l.PreAuthRejected++
		}
	}
	if stage != "" {
		if l.StageFailures == nil {
			l.StageFailures = make(map[string]uint64)
		}
		l.StageFailures[stage]++
	}
	s.listeners[addr] = l
}
