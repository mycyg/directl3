package directl3

import (
	"encoding/binary"
)

const (
	ProtoICMP = 1
	ProtoTCP  = 6
	ProtoUDP  = 17

	TCPFlagFIN = 0x01
	TCPFlagSYN = 0x02
	TCPFlagRST = 0x04
	TCPFlagPSH = 0x08
	TCPFlagACK = 0x10

	ExpressMaxBytes = 180

	ECNNotECT = 0x00
	ECNECT1   = 0x01
	ECNECT0   = 0x02
	ECNCE     = 0x03
)

// PacketMeta holds parsed L3/L4 metadata and scheduling classification.
type PacketMeta struct {
	Version    uint8
	Proto      uint8
	TOS        uint8
	ECN        uint8
	IHL        int
	TotalLen   int
	SrcIP      [4]byte
	DstIP      [4]byte
	SrcPort    uint16
	DstPort    uint16
	TCPFlags   uint8
	PayloadOff int
	PayloadLen int

	Fragmented       bool
	Identification   uint16
	FlowHash         uint32
	SymFlowHash      uint32 // Direction-invariant canonical 5-tuple FNV-1a hash
	IsExpress        bool   // Prefer active Express
	IsControl        bool   // Never drop under bulk backpressure (SYN/FIN/RST/DNS/ICMP)
	IsDual           bool   // Two distinct eligible lanes share a dedup_id
	IsTLSClientHello bool
	IsTCPSYN         bool // TCP SYN or SYN-ACK
	IsTCPFINRST      bool // TCP FIN or RST
}

// ParseAndClassify inspects an IPv4 (or minimal IPv6) packet from TUN and
// computes its Express / Dual-Send / Flow-Pinned bulk classification.
func ParseAndClassify(pkt []byte) PacketMeta {
	var m PacketMeta
	if len(pkt) < 1 {
		m.IsExpress = true
		return m
	}
	m.Version = pkt[0] >> 4
	if m.Version == 4 {
		return parseIPv4(pkt)
	}
	if m.Version == 6 && len(pkt) >= 40 {
		return parseIPv6(pkt)
	}
	// Unknown L3 packet: default to Express.
	m.TotalLen = len(pkt)
	m.IsExpress = true
	return m
}

func parseIPv4(pkt []byte) PacketMeta {
	var m PacketMeta
	m.Version = 4
	if len(pkt) < 20 {
		m.TotalLen = len(pkt)
		m.IsExpress = true
		return m
	}

	m.IHL = int(pkt[0]&0x0f) * 4
	if m.IHL < 20 || m.IHL > len(pkt) {
		m.TotalLen = len(pkt)
		m.IsExpress = true
		return m
	}

	m.TOS = pkt[1]
	m.ECN = m.TOS & 0x03
	m.TotalLen = int(binary.BigEndian.Uint16(pkt[2:4]))
	if m.TotalLen < m.IHL || m.TotalLen > len(pkt) {
		m.TotalLen = len(pkt)
	}
	m.Proto = pkt[9]
	copy(m.SrcIP[:], pkt[12:16])
	copy(m.DstIP[:], pkt[16:20])

	// MF includes the first fragment, even when the UDP header fits.
	if binary.BigEndian.Uint16(pkt[6:8])&0x3fff != 0 {
		m.Fragmented = true
		m.Identification = binary.BigEndian.Uint16(pkt[4:6])
		m.FlowHash = fnv1a5TupleV4(m.SrcIP, m.DstIP, m.Proto, m.Identification, 0)
		return m
	}
	switch m.Proto {
	case ProtoTCP:
		if m.TotalLen >= m.IHL+20 {
			m.SrcPort = binary.BigEndian.Uint16(pkt[m.IHL : m.IHL+2])
			m.DstPort = binary.BigEndian.Uint16(pkt[m.IHL+2 : m.IHL+4])
			dataOff := int(pkt[m.IHL+12]>>4) * 4
			m.TCPFlags = pkt[m.IHL+13]
			if dataOff >= 20 && m.IHL+dataOff <= m.TotalLen {
				m.PayloadOff = m.IHL + dataOff
				m.PayloadLen = m.TotalLen - m.PayloadOff
			}
		}
	case ProtoUDP:
		if m.TotalLen >= m.IHL+8 {
			m.SrcPort = binary.BigEndian.Uint16(pkt[m.IHL : m.IHL+2])
			m.DstPort = binary.BigEndian.Uint16(pkt[m.IHL+2 : m.IHL+4])
			m.PayloadOff = m.IHL + 8
			m.PayloadLen = m.TotalLen - m.PayloadOff
		}
	}

	m.FlowHash = fnv1a5TupleV4(m.SrcIP, m.DstIP, m.Proto, m.SrcPort, m.DstPort)
	m.SymFlowHash = symFnv1a5TupleV4(m.SrcIP, m.DstIP, m.Proto, m.SrcPort, m.DstPort)

	// Control packet detection (never dropped on bulk backpressure).
	isSYN := m.Proto == ProtoTCP && (m.TCPFlags&TCPFlagSYN) != 0
	isFIN := m.Proto == ProtoTCP && (m.TCPFlags&TCPFlagFIN) != 0
	isRST := m.Proto == ProtoTCP && (m.TCPFlags&TCPFlagRST) != 0
	isDNS := (m.Proto == ProtoUDP || m.Proto == ProtoTCP) && (m.SrcPort == 53 || m.DstPort == 53)
	isICMP := m.Proto == ProtoICMP

	m.IsTCPSYN = isSYN
	m.IsTCPFINRST = isFIN || isRST

	if isSYN || isFIN || isRST || isDNS || isICMP {
		m.IsControl = true
	}

	// TLS ClientHello detection: 0x16 0x03 0x01..0x03 at TCP payload start.
	if m.Proto == ProtoTCP && m.PayloadLen >= 3 && m.PayloadOff+3 <= len(pkt) {
		p := pkt[m.PayloadOff : m.PayloadOff+m.PayloadLen]
		if p[0] == 0x16 && p[1] == 0x03 && p[2] >= 0x01 && p[2] <= 0x03 {
			if len(p) < 6 || p[5] == 0x01 {
				m.IsTLSClientHello = true
			}
		}
	}

	// Dual-send for critical latency-sensitive handshake & DNS packets:
	// TCP SYN / SYN-ACK, DNS (:53), and TLS ClientHello.
	if isSYN || isDNS || m.IsTLSClientHello {
		m.IsDual = true
		m.IsControl = true
	}

	// Express classification:
	// TCP SYN/SYN-ACK/FIN/RST, DNS (:53), ICMP, or total length <= 180 bytes.
	if m.IsControl || m.TotalLen <= ExpressMaxBytes {
		m.IsExpress = true
	}

	return m
}

func parseIPv6(pkt []byte) PacketMeta {
	var m PacketMeta
	m.Version = 6
	m.TotalLen = len(pkt)
	m.Proto = pkt[6] // Next Header
	const hdrLen = 40
	switch m.Proto {
	case ProtoTCP:
		if len(pkt) >= hdrLen+20 {
			m.SrcPort = binary.BigEndian.Uint16(pkt[hdrLen : hdrLen+2])
			m.DstPort = binary.BigEndian.Uint16(pkt[hdrLen+2 : hdrLen+4])
			dataOff := int(pkt[hdrLen+12]>>4) * 4
			m.TCPFlags = pkt[hdrLen+13]
			if dataOff >= 20 && hdrLen+dataOff <= len(pkt) {
				m.PayloadOff = hdrLen + dataOff
				m.PayloadLen = len(pkt) - m.PayloadOff
			}
		}
	case ProtoUDP:
		if len(pkt) >= hdrLen+8 {
			m.SrcPort = binary.BigEndian.Uint16(pkt[hdrLen : hdrLen+2])
			m.DstPort = binary.BigEndian.Uint16(pkt[hdrLen+2 : hdrLen+4])
			m.PayloadOff = hdrLen + 8
			m.PayloadLen = len(pkt) - m.PayloadOff
		}
	}

	// FNV-1a over IPv6 src(16) + dst(16) + proto + ports
	var h uint32 = 2166136261
	for _, b := range pkt[8:40] {
		h ^= uint32(b)
		h *= 16777619
	}
	h ^= uint32(m.Proto)
	h *= 16777619
	h ^= uint32(m.SrcPort >> 8)
	h *= 16777619
	h ^= uint32(m.SrcPort & 0xff)
	h *= 16777619
	h ^= uint32(m.DstPort >> 8)
	h *= 16777619
	h ^= uint32(m.DstPort & 0xff)
	h *= 16777619
	m.FlowHash = h
	m.SymFlowHash = symFnv1a5TupleV6(pkt[8:24], pkt[24:40], m.Proto, m.SrcPort, m.DstPort)

	isSYN := m.Proto == ProtoTCP && (m.TCPFlags&TCPFlagSYN) != 0
	isFIN := m.Proto == ProtoTCP && (m.TCPFlags&TCPFlagFIN) != 0
	isRST := m.Proto == ProtoTCP && (m.TCPFlags&TCPFlagRST) != 0
	isDNS := (m.Proto == ProtoUDP || m.Proto == ProtoTCP) && (m.SrcPort == 53 || m.DstPort == 53)
	isICMPv6 := m.Proto == 58

	m.IsTCPSYN = isSYN
	m.IsTCPFINRST = isFIN || isRST

	if m.Proto == ProtoTCP && m.PayloadLen >= 3 && m.PayloadOff+3 <= len(pkt) {
		p := pkt[m.PayloadOff : m.PayloadOff+m.PayloadLen]
		if p[0] == 0x16 && p[1] == 0x03 && p[2] >= 0x01 && p[2] <= 0x03 {
			if len(p) < 6 || p[5] == 0x01 {
				m.IsTLSClientHello = true
			}
		}
	}
	if isSYN || isDNS || m.IsTLSClientHello {
		m.IsDual = true
		m.IsControl = true
	}
	if isSYN || isFIN || isRST || isDNS || isICMPv6 {
		m.IsControl = true
	}
	if m.IsControl || m.TotalLen <= ExpressMaxBytes {
		m.IsExpress = true
	}
	return m
}

// fnv1a5TupleV4 computes a deterministic 32-bit FNV-1a hash of the IPv4 5-tuple.
func fnv1a5TupleV4(srcIP, dstIP [4]byte, proto uint8, srcPort, dstPort uint16) uint32 {
	const (
		offset32 = 2166136261
		prime32  = 16777619
	)
	var buf [13]byte
	copy(buf[0:4], srcIP[:])
	copy(buf[4:8], dstIP[:])
	buf[8] = proto
	binary.BigEndian.PutUint16(buf[9:11], srcPort)
	binary.BigEndian.PutUint16(buf[11:13], dstPort)

	var h uint32 = offset32
	for _, b := range buf {
		h ^= uint32(b)
		h *= prime32
	}
	return h
}

// symFnv1a5TupleV4 computes a canonical direction-invariant 32-bit FNV-1a hash
// of the IPv4 5-tuple by ordering (SrcIP, SrcPort) vs (DstIP, DstPort)
// lexicographically so Client->Site and Site->Client produce the exact same hash.
func symFnv1a5TupleV4(srcIP, dstIP [4]byte, proto uint8, srcPort, dstPort uint16) uint32 {
	swap := false
	for i := 0; i < 4; i++ {
		if srcIP[i] != dstIP[i] {
			swap = srcIP[i] > dstIP[i]
			break
		}
		if i == 3 && srcPort > dstPort {
			swap = true
		}
	}
	if swap {
		return fnv1a5TupleV4(dstIP, srcIP, proto, dstPort, srcPort)
	}
	return fnv1a5TupleV4(srcIP, dstIP, proto, srcPort, dstPort)
}

// symFnv1a5TupleV6 computes a canonical direction-invariant 32-bit FNV-1a hash
// of an IPv6 5-tuple by ordering (srcIP, srcPort) vs (dstIP, dstPort)
// lexicographically.
func symFnv1a5TupleV6(srcIP, dstIP []byte, proto uint8, srcPort, dstPort uint16) uint32 {
	const (
		offset32 = 2166136261
		prime32  = 16777619
	)
	swap := false
	for i := 0; i < 16; i++ {
		if srcIP[i] != dstIP[i] {
			swap = srcIP[i] > dstIP[i]
			break
		}
		if i == 15 && srcPort > dstPort {
			swap = true
		}
	}
	ipA, portA, ipB, portB := srcIP, srcPort, dstIP, dstPort
	if swap {
		ipA, portA, ipB, portB = dstIP, dstPort, srcIP, srcPort
	}

	var h uint32 = offset32
	for i := 0; i < 16; i++ {
		h ^= uint32(ipA[i])
		h *= prime32
	}
	for i := 0; i < 16; i++ {
		h ^= uint32(ipB[i])
		h *= prime32
	}
	h ^= uint32(proto)
	h *= prime32
	h ^= uint32(portA >> 8)
	h *= prime32
	h ^= uint32(portA & 0xff)
	h *= prime32
	h ^= uint32(portB >> 8)
	h *= prime32
	h ^= uint32(portB & 0xff)
	h *= prime32
	return h
}

// SelectBulkLane is the legacy v1.1 mapping. It maps a flow hash to bulk lane index 1..numBulkLanes.
// If totalLanes <= 1, returns 0.
func SelectBulkLane(flowHash uint32, totalLanes int) int {
	if totalLanes <= 1 {
		return 0
	}
	bulkCount := totalLanes - 1
	return 1 + int(flowHash%uint32(bulkCount))
}

// MarkECNCE marks ECN Congestion Experienced (CE = 0b11) in-place on an IPv4
// packet if and only if it is currently ECT(0) (0b10) or ECT(1) (0b01), and
// incrementally updates the IPv4 header checksum per RFC 1624.
// Returns true if the packet was modified.
func MarkECNCE(pkt []byte) bool {
	if len(pkt) < 20 || (pkt[0]>>4) != 4 {
		return false
	}
	ecn := pkt[1] & 0x03
	if ecn != ECNECT1 && ecn != ECNECT0 {
		return false
	}

	oldWord := uint16(pkt[0])<<8 | uint16(pkt[1])
	pkt[1] |= ECNCE
	newWord := uint16(pkt[0])<<8 | uint16(pkt[1])

	oldSum := binary.BigEndian.Uint16(pkt[10:12])
	// RFC 1624 Eq. 3: HC' = ~(~HC + ~m + m') in 1's complement arithmetic.
	sum := uint32(^oldSum) + uint32(^oldWord) + uint32(newWord)
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	newSum := ^uint16(sum)
	binary.BigEndian.PutUint16(pkt[10:12], newSum)
	return true
}

// IPv4HeaderChecksum computes the full RFC 1071 ones'-complement checksum over
// an IPv4 header (including bytes 10..11). For a valid packet, this returns 0.
func IPv4HeaderChecksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(hdr); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	if len(hdr)%2 == 1 {
		sum += uint32(hdr[len(hdr)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// ExtractIPv4SrcDst extracts the source and destination IPv4 addresses from pkt
// without allocating. Returns ok=false if pkt is not a valid IPv4 header.
func ExtractIPv4SrcDst(pkt []byte) (src, dst [4]byte, ok bool) {
	if len(pkt) < 20 || (pkt[0]>>4) != 4 {
		return src, dst, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || ihl > len(pkt) {
		return src, dst, false
	}
	copy(src[:], pkt[12:16])
	copy(dst[:], pkt[16:20])
	return src, dst, true
}

// HasECT reports whether pkt carries an ECN-Capable Transport codepoint
// (ECT(0)=0b10 or ECT(1)=0b01) in its IPv4 TOS or IPv6 Traffic Class field.
func HasECT(pkt []byte) bool {
	if len(pkt) < 20 {
		return false
	}
	ver := pkt[0] >> 4
	if ver == 4 {
		ecn := pkt[1] & 0x03
		return ecn == ECNECT0 || ecn == ECNECT1
	}
	if ver == 6 && len(pkt) >= 40 {
		// IPv6 Traffic Class spans low 4 bits of byte 0 and high 4 bits of byte 1;
		// ECN occupies the low 2 bits of Traffic Class (bits 5..4 of byte 1).
		ecn := (pkt[1] >> 4) & 0x03
		return ecn == ECNECT0 || ecn == ECNECT1
	}
	return false
}
