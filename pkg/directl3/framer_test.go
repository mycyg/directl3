package directl3

import (
	"encoding/binary"
	"encoding/json"
	"sync"
	"testing"
	"time"
)

func buildIPv4TCP(srcIP, dstIP [4]byte, srcPort, dstPort uint16, seq uint32, tcpFlags uint8, tos uint8, payload []byte) []byte {
	totalLen := 20 + 20 + len(payload)
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	pkt[1] = tos
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[8] = 64
	pkt[9] = ProtoTCP
	copy(pkt[12:16], srcIP[:])
	copy(pkt[16:20], dstIP[:])
	binary.BigEndian.PutUint16(pkt[10:12], IPv4HeaderChecksum(pkt[:20]))

	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint32(pkt[24:28], seq)
	pkt[32] = 0x50
	pkt[33] = tcpFlags
	copy(pkt[40:], payload)
	return pkt
}

func buildIPv4UDP(srcIP, dstIP [4]byte, srcPort, dstPort uint16, payload []byte) []byte {
	totalLen := 20 + 8 + len(payload)
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[8] = 64
	pkt[9] = ProtoUDP
	copy(pkt[12:16], srcIP[:])
	copy(pkt[16:20], dstIP[:])
	binary.BigEndian.PutUint16(pkt[10:12], IPv4HeaderChecksum(pkt[:20]))

	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(8+len(payload)))
	copy(pkt[28:], payload)
	return pkt
}

func buildIPv4ICMP(srcIP, dstIP [4]byte, payload []byte) []byte {
	totalLen := 20 + 8 + len(payload)
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[8] = 64
	pkt[9] = ProtoICMP
	copy(pkt[12:16], srcIP[:])
	copy(pkt[16:20], dstIP[:])
	binary.BigEndian.PutUint16(pkt[10:12], IPv4HeaderChecksum(pkt[:20]))
	pkt[20] = 8
	copy(pkt[28:], payload)
	return pkt
}

func TestIPv4ParserAndClassification(t *testing.T) {
	src := [4]byte{10, 88, 17, 2}
	dst := [4]byte{198, 51, 100, 1}

	syn := buildIPv4TCP(src, dst, 51000, 443, 1, TCPFlagSYN, 0, nil)
	if m := ParseAndClassify(syn); !m.IsExpress || !m.IsControl || !m.IsDual {
		t.Fatalf("SYN misclassified: %+v", m)
	}

	synAck := buildIPv4TCP(dst, src, 443, 51000, 1, TCPFlagSYN|TCPFlagACK, 0, nil)
	if m := ParseAndClassify(synAck); !m.IsExpress || !m.IsControl || !m.IsDual {
		t.Fatalf("SYN-ACK misclassified: %+v", m)
	}

	fin := buildIPv4TCP(src, dst, 51000, 443, 2, TCPFlagFIN|TCPFlagACK, 0, nil)
	if m := ParseAndClassify(fin); !m.IsExpress || !m.IsControl || m.IsDual {
		t.Fatalf("FIN misclassified: %+v", m)
	}

	dns := buildIPv4UDP(src, dst, 53000, 53, make([]byte, 48))
	if m := ParseAndClassify(dns); !m.IsExpress || !m.IsControl || !m.IsDual {
		t.Fatalf("DNS misclassified: %+v", m)
	}

	icmp := buildIPv4ICMP(src, dst, make([]byte, 256))
	if m := ParseAndClassify(icmp); !m.IsExpress || !m.IsControl || m.IsDual {
		t.Fatalf("ICMP misclassified: %+v", m)
	}

	ack := buildIPv4TCP(src, dst, 51000, 443, 10, TCPFlagACK, 0, nil)
	if m := ParseAndClassify(ack); !m.IsExpress || m.IsDual {
		t.Fatalf("small ACK misclassified: %+v", m)
	}

	chPayload := make([]byte, 472)
	chPayload[0] = 0x16
	chPayload[1] = 0x03
	chPayload[2] = 0x01
	chPayload[5] = 0x01
	tlsCH := buildIPv4TCP(src, dst, 51000, 443, 11, TCPFlagPSH|TCPFlagACK, 0, chPayload)
	if m := ParseAndClassify(tlsCH); !m.IsTLSClientHello || !m.IsDual || !m.IsExpress {
		t.Fatalf("TLS ClientHello misclassified: %+v", m)
	}

	bulkPayload := make([]byte, 1340)
	bulk1 := buildIPv4TCP(src, dst, 51000, 443, 100, TCPFlagACK, ECNECT0, bulkPayload)
	m1 := ParseAndClassify(bulk1)
	if m1.IsExpress || m1.IsControl || m1.IsDual {
		t.Fatalf("bulk packet misclassified: %+v", m1)
	}
	lane1 := SelectBulkLane(m1.FlowHash, 5)
	if lane1 < 1 || lane1 > 4 {
		t.Fatalf("bulk lane %d out of 1..4", lane1)
	}
	for seq := uint32(101); seq < 200; seq++ {
		pkt := buildIPv4TCP(src, dst, 51000, 443, seq, TCPFlagACK, ECNECT0, bulkPayload)
		if got := SelectBulkLane(ParseAndClassify(pkt).FlowHash, 5); got != lane1 {
			t.Fatalf("flow hash changed lane from %d to %d", lane1, got)
		}
	}
}

func TestECNCEMarkAndChecksumValidity(t *testing.T) {
	src := [4]byte{10, 88, 17, 2}
	dst := [4]byte{198, 51, 100, 20}

	for dscp := 0; dscp < 64; dscp++ {
		for ecn := uint8(0); ecn < 4; ecn++ {
			tos := uint8(dscp<<2) | ecn
			pkt := buildIPv4TCP(src, dst, 40000+uint16(dscp), 443, 1, TCPFlagACK, tos, make([]byte, 1200))
			if cs := IPv4HeaderChecksum(pkt[:20]); cs != 0 {
				t.Fatalf("initial header checksum invalid: 0x%04x", cs)
			}
			origTOS := pkt[1]
			marked := MarkECNCE(pkt)
			if ecn == ECNECT0 || ecn == ECNECT1 {
				if !marked {
					t.Fatalf("dscp=%d ecn=%d: expected MarkECNCE=true", dscp, ecn)
				}
				if pkt[1] != (origTOS | ECNCE) {
					t.Fatalf("dscp=%d ecn=%d: got TOS=0x%02x want 0x%02x", dscp, ecn, pkt[1], origTOS|ECNCE)
				}
				if cs := IPv4HeaderChecksum(pkt[:20]); cs != 0 {
					t.Fatalf("dscp=%d ecn=%d: post-ECN checksum invalid: 0x%04x", dscp, ecn, cs)
				}
			} else if marked {
				t.Fatalf("dscp=%d ecn=%d: expected MarkECNCE=false", dscp, ecn)
			}
		}
	}
}

func TestDedupRing512Window(t *testing.T) {
	ring := NewDedupRing()
	if ring.IsDuplicate(0) {
		t.Fatal("first id=0 should not be duplicate")
	}
	if !ring.IsDuplicate(0) {
		t.Fatal("second id=0 must be duplicate")
	}
	for id := uint16(1); id <= 511; id++ {
		if ring.IsDuplicate(id) {
			t.Fatalf("fresh id=%d reported duplicate", id)
		}
	}
	if !ring.IsDuplicate(0) || !ring.IsDuplicate(511) {
		t.Fatal("expected id=0 and id=511 in 512-entry window")
	}
	if ring.IsDuplicate(512) {
		t.Fatal("fresh id=512 reported duplicate")
	}
	if ring.IsDuplicate(0) {
		t.Fatal("evicted id=0 should no longer be duplicate")
	}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(base uint16) {
			defer wg.Done()
			for i := uint16(0); i < 500; i++ {
				ring.IsDuplicate(base + i)
			}
		}(uint16(g * 1000))
	}
	wg.Wait()
}

func TestControlFramingAndMACVerification(t *testing.T) {
	kg, err := Keygen()
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewPeerStore([]PeerConfig{{
		ID:         "peer-one",
		ShortID:    kg.ShortIDHex,
		TokenHex:   kg.TokenHex,
		AssignedIP: "10.88.17.2",
	}})
	if err != nil {
		t.Fatal(err)
	}
	tok, _ := ParseTokenHex(kg.TokenHex)
	mac := ComputeLaneInitMAC(tok, "peer-one", 2, 5, 0x1122334455667788)

	raw, err := EncodeCtrlLaneInit(CtrlLaneInitMsg{
		PeerID:     "peer-one",
		TokenHMAC:  mac,
		LaneID:     2,
		TotalLanes: 5,
		SessionID:  0x1122334455667788,
	})
	if err != nil {
		t.Fatal(err)
	}
	dec, err := DecodeCtrlLaneInit(raw)
	if err != nil {
		t.Fatal(err)
	}
	if dec.PeerID != "peer-one" || dec.LaneID != 2 || dec.TotalLanes != 5 || dec.SessionID != 0x1122334455667788 {
		t.Fatalf("CtrlLaneInit round-trip mismatch: %+v", dec)
	}
	if _, ok := VerifyLaneInitMAC(store, dec); !ok {
		t.Fatal("VerifyLaneInitMAC failed for valid message")
	}
	dec.TokenHMAC[0] ^= 0xff
	if _, ok := VerifyLaneInitMAC(store, dec); ok {
		t.Fatal("VerifyLaneInitMAC accepted tampered MAC")
	}

	ka := EncodeCtrlKeepalive(1700000000123)
	if ms, err := DecodeCtrlKeepalive(ka); err != nil || ms != 1700000000123 {
		t.Fatalf("CtrlKeepalive mismatch: ms=%d err=%v", ms, err)
	}
	dr := EncodeCtrlDrain(3)
	if lid, err := DecodeCtrlDrain(dr); err != nil || lid != 3 {
		t.Fatalf("CtrlDrain mismatch: lid=%d err=%v", lid, err)
	}
	dm := EncodeCtrlDormant(true, DormantModeKeepLane0)
	if dorm, mode, err := DecodeCtrlDormant(dm); err != nil || !dorm || mode != DormantModeKeepLane0 {
		t.Fatalf("CtrlDormant mismatch: dorm=%v mode=%q err=%v", dorm, mode, err)
	}
}

func TestConfigV1ValidationAndJSONDurations(t *testing.T) {
	kg, err := Keygen()
	if err != nil {
		t.Fatal(err)
	}
	rawJSON := `{
		"mode": "server",
		"transport": "reality-std",
		"listen_addrs": [":443", ":8443"],
		"reality_private_key": "` + kg.PrivateKeyHex + `",
		"reality_dest": "www.example.com:443",
		"reality_server_names": ["www.example.com"],
		"peers": [
			{"id": "peer-a", "short_id": "` + kg.ShortIDHex + `", "token_hex": "` + kg.TokenHex + `", "assigned_ip": "10.88.17.2"}
		],
		"tfc": {"profile": "stealth-bucket", "agg_window": "3ms"},
		"health": {"tx_silence_probe": "3s", "pong_timeout": "2500ms"},
		"lifecycle": {"dormant_mode": "keep_lane0", "dormant_after": "3m", "roll_age_min": "6m", "roll_age_max": "15m"},
		"fallback_guard": {"mirror_cap": 32, "phase1_max_duration": "2s"}
	}`

	cfg := DefaultConfig()
	if err := json.Unmarshal([]byte(rawJSON), &cfg); err != nil {
		t.Fatalf("Unmarshal v1 config failed: %v", err)
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("NormalizeAndValidate failed: %v", err)
	}
	if cfg.Lifecycle.DormantAfter != 3*time.Minute || cfg.Lifecycle.RollAgeMin != 6*time.Minute || cfg.Lifecycle.RollAgeMax != 15*time.Minute {
		t.Fatalf("unexpected lifecycle durations: %+v", cfg.Lifecycle)
	}
	if cfg.Health.TxSilenceProbe != 3*time.Second || cfg.Health.PongTimeout != 2500*time.Millisecond {
		t.Fatalf("unexpected health durations: %+v", cfg.Health)
	}
	if len(cfg.ListenAddrs) != 2 || cfg.ListenAddrs[0] != ":443" || cfg.ListenAddrs[1] != ":8443" {
		t.Fatalf("unexpected listen_addrs: %v", cfg.ListenAddrs)
	}

	// Placeholder key must be rejected!
	badCfg := cfg
	badCfg.RealityPrivateKey = "REPLACE_WITH_REAL_KEY_000000000000000000000000000000000000000000"
	if err := badCfg.NormalizeAndValidate(); err == nil {
		t.Fatal("NormalizeAndValidate unexpectedly accepted placeholder reality_private_key")
	}
}

func TestEntryManagerPriorityFailoverAndIdleFailback(t *testing.T) {
	entries := []EntryConfig{
		{Name: "backup", Addr: "127.0.0.1:8443", Priority: 2},
		{Name: "primary", Addr: "127.0.0.1:443", Priority: 1},
	}
	em, err := NewEntryManager(entries, DefaultEntryFailoverConfig())
	if err != nil {
		t.Fatal(err)
	}
	em.SetSwitchCooldown(0)

	if got := em.ActiveEntry().Name; got != "primary" {
		t.Fatalf("initial ActiveEntry = %q, want primary", got)
	}
	if !em.ShouldFailover(true, 1, 5) {
		t.Fatal("ShouldFailover(lane0Blackholed=true) must be true")
	}
	if !em.ShouldFailover(false, 3, 5) {
		t.Fatal("ShouldFailover(3/5 >= 0.5) must be true")
	}
	if em.ShouldFailover(false, 1, 5) {
		t.Fatal("ShouldFailover(1/5 < 0.5) must be false")
	}

	now := time.Now()
	next, ok := em.TriggerFailover("primary", now)
	if !ok || next.Name != "backup" || em.Switches() != 1 {
		t.Fatalf("TriggerFailover got (%q, %v, switches=%d)", next.Name, ok, em.Switches())
	}
	// Duplicate concurrent failover for already-switched "primary" MUST be a no-op (no double-flip!).
	if cur, switched := em.TriggerFailover("primary", now); switched || cur.Name != "backup" || em.Switches() != 1 {
		t.Fatalf("duplicate TriggerFailover(primary) unexpectedly flipped: (%q, %v, switches=%d)", cur.Name, switched, em.Switches())
	}

	// Primary passes 3 healthy probes while throughput is HIGH (500 KBps > 200 KBps) -> NO failback yet.
	for i := 0; i < 3; i++ {
		if _, fb := em.RecordStandbyProbe(0, true, 500.0, now); fb {
			t.Fatal("failback triggered during high throughput")
		}
	}
	// Once throughput drops <= 200 KBps -> failback triggers cleanly!
	fbEntry, fb := em.RecordStandbyProbe(0, true, 50.0, now)
	if !fb || fbEntry.Name != "primary" || em.Switches() != 2 {
		t.Fatalf("expected failback to primary, got (%q, %v, switches=%d)", fbEntry.Name, fb, em.Switches())
	}
}

func TestInspectBlockFragState(t *testing.T) {
	makeSub := func(st uint8, n int) []byte {
		b := make([]byte, SubEntryHeaderLen+n)
		b[0] = st
		binary.BigEndian.PutUint16(b[1:3], uint16(n))
		return b
	}

	// Complete IP + chaff -> (false, false)
	b1 := append(makeSub(SubIPComplete, 40), SubChaffEnd, 0xaa, 0xbb)
	if sc, eo := inspectBlockFragState(b1); sc || eo {
		t.Fatalf("complete block got (%v, %v), want (false, false)", sc, eo)
	}

	// Complete IP + FragStart -> (false, true)
	b2 := append(makeSub(SubIPComplete, 40), makeSub(SubIPFragStart, 100)...)
	if sc, eo := inspectBlockFragState(b2); sc || !eo {
		t.Fatalf("start block got (%v, %v), want (false, true)", sc, eo)
	}

	// FragCont -> (true, true)
	b3 := makeSub(SubIPFragCont, 100)
	if sc, eo := inspectBlockFragState(b3); !sc || !eo {
		t.Fatalf("cont block got (%v, %v), want (true, true)", sc, eo)
	}

	// FragEnd + chaff -> (true, false)
	b4 := append(makeSub(SubIPFragEnd, 50), SubChaffEnd)
	if sc, eo := inspectBlockFragState(b4); !sc || eo {
		t.Fatalf("end block got (%v, %v), want (true, false)", sc, eo)
	}

	// Compound: FragEnd followed by new FragStart in same block -> (true, true)
	b5 := append(makeSub(SubIPFragEnd, 50), makeSub(SubIPFragStart, 100)...)
	if sc, eo := inspectBlockFragState(b5); !sc || !eo {
		t.Fatalf("compound end+start block got (%v, %v), want (true, true)", sc, eo)
	}

	// Pure chaff -> (false, false)
	if sc, eo := inspectBlockFragState([]byte{SubChaffEnd, 1, 2, 3}); sc || eo {
		t.Fatalf("pure chaff got (%v, %v), want (false, false)", sc, eo)
	}
}
