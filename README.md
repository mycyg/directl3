# DirectL3

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](https://www.gnu.org/licenses/agpl-3.0)
[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go)](go.mod)

A single-binary, multi-lane, multi-path **Layer-3 IPv4 tunnel protocol** written in Go over pure TCP streams.

## Capabilities

- **Native Stack Preservation**: Forwards raw Layer-3 IPv4 packets over TUN without TCP termination or TLS re-origination. Endpoints negotiate TCP, TLS 1.3 (JA3/JA4, post-quantum key shares), and HTTP/2 directly with destination servers.
- **Multi-Topology Path Convergence & Elastic Scaling**: Converges multiple L4 ingress paths (primary, dynamically elected hot standby, and on-demand cold standbys via stateless L4 DNAT/SNAT relays or direct links) onto a single exit peer context, TUN address, and NAT state. Supports 20-slot `LayoutVersionV2` elastic `5+1+0+0` scaling (full `1 Express + 4 Bulk` lanes on whichever path is active, `1` live hot standby, `0` cold sockets — `6` steady-state sockets total) with dual-layout v1.2 compatibility and 7-byte generation-monotonic `CtrlPathState (0x07)` sync.
- **Adaptive Primary & Bidirectional Telemetry**: Combines Linux `TCP_INFO` / `TCP_MAXSEG` kernel telemetry, post-publish `CtrlFeatures (0x08)` negotiation, 28-byte downlink `CtrlPathTelemetry (0x09)`, and bounded authenticated capacity probing (`CtrlPathProbe* 0x0C–0x0E`) to detect soft-degraded grey failures, reject capacity-starved standbys, and promote healthier paths under strict single-active-path forwarding.
- **Packet-Layer Loss & Queue Resilience**: Aligns outer TFC blocks to negotiated `TCP_MAXSEG` (`preserve-ip` dual-cap or `unified-mtu`), migrates graduated flows off stalled same-path Bulk lanes via ETA Flowlet/stall scheduling without disturbing handshake coherency (`24 KiB` / `8s`), prioritizes pure TCP ACK/SACK packets via dedicated preemption queues, dynamically scales `TCP_NOTSENT_LOWAT` with 64-bucket DRR fairness, suppresses gap chaff under congestion/loss, and replaces degraded lanes via TCP-progress-aware Soft-Replace MBB (`DataWriteTimeout 8s`, adaptive `PongTimeout`, `CtrlLaneAdvisory 0x0F`).
- **Pluggable Transports & TFC Shaping**: Supports `reality-std` (TLS 1.3 with bounded two-phase fallback isolation), RFC 9484 HTTP/2 `CONNECT-IP`, and `lowentropy` framing, paired with `stealth-bucket` (`[256, 512, 1024, 1424]`), `tfc-cbr`, or `perf` shaping, epoch-isolated queuing, and RFC 1624 ECN CE marking.
- **Per-Peer Isolation & Telemetry**: Isolated per-peer pools with IPv4 source anti-spoofing, per-listener handshake counters, `<= 10s` bidirectional blackhole detection, and online `SIGHUP` peer credential reload/revocation.

## Protocol Comparison

| Capability | App-Layer Proxy (SOCKS5/HTTP) | WireGuard (UDP) | RFC 9484 `CONNECT-IP` | **DirectL3** |
| :--- | :---: | :---: | :---: | :---: |
| **Native Endpoint TCP / TLS / JA4 Stack** | Re-originated | Preserved | Preserved | **Preserved** |
| **Outer Transport** | TCP / TLS | UDP | HTTP/2 (TCP) / HTTP/3 | **Pure TCP** (`reality-std` / `connect-ip` / `lowentropy`) |
| **Natural `TCP : TLS : HTTP` Timing** | Relay / split artifacts | Natural (`~1:1:1`) | Single stream | **Coherent (`~1:1:1` median)** |
| **Multi-Lane HoL & Stalled-Lane Recovery** | No | N/A (UDP) | Single stream | **Yes (`1+4` Bulk + ETA Flowlet + ACK priority)** |
| **Multi-Topology Adaptive Failover** | Drops TCP | Single endpoint | Single endpoint | **Yes (`5+1+0+0`, downlink telemetry, capacity probe)** |
| **Built-in Traffic Shaping (TFC)** | No | No | No | **Yes (MSS-aligned `stealth-bucket` / `tfc-cbr` / `perf`)** |

## Benchmark Results

### 1. Inner Handshake Timing Coherency (`TCP : TLS : HTTP`)
Interleaved 10-sample fresh-connection tests (`--no-keepalive`, multi-packet TLS 1.3 certificate chain, pure L3 TUN interfaces on the same `~220 ms` WAN link):

| Tunnel | TCP p50 | TLS Delta p50 | HTTP Delta p50 | Total TTFB p50 | **TLS / TCP (p50)** | **HTTP / TCP (p50)** |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| WireGuard (UDP baseline) | 235.8 ms | 262.8 ms | 229.5 ms | 745.8 ms | `1.12×` | `0.98×` |
| **DirectL3 (TCP, `stealth-bucket`)** | **221.3 ms** | **270.6 ms** | **221.3 ms** | **717.3 ms** | **`1.22×`** | **`0.98×`** |

Lower-RTT (`~130 ms`) WAN path (`DirectL3`, `stealth-bucket`):
- Multi-packet TLS 1.3 certificate chain: TCP p50 `133.6 ms`, TLS delta p50 `174.1 ms` (`1.30×`), HTTP delta p50 `130.2 ms` (`0.98×`), TTFB p50 **`451.3 ms`**.
- Cloudflare TLS 1.3: TCP p50 `138.0 ms`, TLS delta p50 `186.7 ms` (`1.42×`), HTTP delta p50 `140.9 ms` (`1.08×`), TTFB p50 **`522.8 ms`**.

### 2. Interactive Latency Under 10 MB Background Download
| Condition (`DirectL3`, `stealth-bucket`) | Foreground HTTPS `204` TTFB (p50) | Delta vs. Unloaded | Queue Sojourn (p95) | Server TFC Expansion |
| :--- | ---: | ---: | ---: | ---: |
| Unloaded | 717.3 ms | — | 0.17 ms | — |
| **Concurrent 10 MB Download** | **725.7 ms** | **`+8.4 ms`** | **`0.82 ms`** | **`1.06×`** |

### 3. Multi-Lane Head-of-Line Mitigation (24% Downlink Packet Loss)
Short HTTPS `204` requests (`12` samples) under `24%` random downlink packet loss:

| Configuration | Median Latency | Worst-Case Tail | Requests `> 500 ms` |
| :--- | ---: | ---: | ---: |
| Single TCP Lane (`lanes=1`) | 356.6 ms | 1975.0 ms | `5 / 12` |
| **DirectL3 5-Lane Pool (`lanes=5`)** | **285.4 ms** | **709.1 ms** (`-64%`) | **`1 / 12`** |

### 4. Multi-Topology Elastic Profile (v1.3, 4 Paths / 20 Logical Slots)
| Metric | Value |
| :--- | :--- |
| Default Layout | `Active Path` (`1 Express + 4 Bulk`) + Dynamic `Hot Standby` (`1 Express`) + `Cold Standbys` (`0` sockets) |
| Steady-State Outer Sockets | `6 / 20` active (`0` cold sockets, `0` standby chaff) |
| Path Control & Telemetry Overhead | `7 B` `CtrlPathState (0x07)` + `28 B` `CtrlPathTelemetry (0x09)` + `13 B` post-publish `CtrlFeatures (0x08)` |
| Same-Path Stalled-Lane Recovery | Flowlet/stall ETA migration + `TCP_INFO`-aware Soft-Replace MBB (`< 10 ms` ACK preemption p95 under saturation) |
| Verified Hot-Standby Takeover | `1 RTT` (`SET/ACK`, preserving inner TUN/NAT state and `DedupRing`) |

## License

GNU Affero General Public License v3.0 ([`LICENSE`](LICENSE)).
