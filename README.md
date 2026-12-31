# DirectL3

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](https://www.gnu.org/licenses/agpl-3.0)
[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go)](go.mod)

A single-binary, multi-lane, multi-path **Layer-3 IPv4 tunnel protocol** written in Go over pure TCP streams.

## Capabilities

- **Native Stack Preservation**: Forwards raw Layer-3 IPv4 packets over TUN without TCP termination or TLS re-origination. Endpoints negotiate TCP, TLS 1.3 (JA3/JA4, post-quantum key shares), and HTTP/2 directly with destination servers.
- **Multi-Topology Path Convergence**: Converges multiple L4 ingress paths (primary, hot standby, and on-demand cold standbys via stateless L4 DNAT/SNAT relays or direct links) onto a single exit peer context, TUN address, and NAT state. Maintains minimal steady-state sockets (e.g., `3` primary + `1` verified hot standby across a `9`-slot layout), enforces strict single-active-path forwarding by default, and synchronizes active path state bidirectionally using a 7-byte generation-monotonic `CtrlPathState (0x07)` frame with CRC32C topology verification.
- **Shadow Warmup & Verified MBB**: Separates path readiness (`Dialing → Authenticated → Attached → Verified`) from traffic forwarding. Multi-lane degradation triggers hot-standby verification and on-demand cold-standby warmup; make-before-break lane rolls validate candidates end-to-end before atomic swap; cross-path correlated handshake failures pause planned rolls while preserving active sessions.
- **Coherent Timing & Flow Affinity**: Bidirectional TCP handshake-phase lane coherency (`24 KiB` / `8s`), sample-weighted `RTTVar` + three-layer queue sojourn scoring, independent 1024-entry non-DNS UDP flow affinity with IPv4 fragment-first routing, zero-wait immediate flush, and MTU-aligned `1424 B` outer blocks keep `TCP ≈ TLS ≈ HTTP` round-trip timing close to direct links (`~1:1:1`).
- **Pluggable Transports & TFC Shaping**: Supports `reality-std` (TLS 1.3 with bounded two-phase fallback isolation), RFC 9484 HTTP/2 `CONNECT-IP`, and `lowentropy` framing, paired with `stealth-bucket` (`[256, 512, 1024, 1424]`), `tfc-cbr`, or `perf` shaping, epoch-isolated queuing, bounded socket writes, and RFC 1624 ECN CE marking.
- **Per-Peer Isolation & Telemetry**: Isolated per-peer pools with IPv4 source anti-spoofing, per-listener handshake counters, `~8s` bidirectional blackhole detection with unacked-TX tracking, and online `SIGHUP` peer credential reload/revocation.

## Protocol Comparison

| Capability | App-Layer Proxy (SOCKS5/HTTP) | WireGuard (UDP) | RFC 9484 `CONNECT-IP` | **DirectL3** |
| :--- | :---: | :---: | :---: | :---: |
| **Native Endpoint TCP / TLS / JA4 Stack** | Re-originated | Preserved | Preserved | **Preserved** |
| **Outer Transport** | TCP / TLS | UDP | HTTP/2 (TCP) / HTTP/3 | **Pure TCP** (`reality-std` / `connect-ip` / `lowentropy`) |
| **Natural `TCP : TLS : HTTP` Timing** | Relay / split artifacts | Natural (`~1:1:1`) | Single stream | **Coherent (`~1:1:1` median)** |
| **Multi-Lane HoL Loss Mitigation** | No | N/A (UDP) | Single stream | **Yes (per-path lanes + ECN + dual-send)** |
| **Multi-Topology Single-Exit Failover** | Drops TCP | Single endpoint | Single endpoint | **Yes (1 primary + hot + cold, `CtrlPathState`)** |
| **Built-in Traffic Shaping (TFC)** | No | No | No | **Yes (`stealth-bucket` / `tfc-cbr` / `perf`)** |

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

### 4. Multi-Topology Single-Exit Profile (4 Paths / 9 Slots)
| Metric | Value |
| :--- | :--- |
| Default Layout | `Path 1` Primary (`3` lanes) + `Path 2` Hot Standby (`1` lane live, `1` on-demand) + `Path 3–4` Cold Standbys (`2×2` on-demand) |
| Steady-State Outer Sockets | `4 / 9` active (`0` cold sockets, `0` standby chaff) |
| Path Sync Control Overhead | `7 B` (`CtrlPathState 0x07`: `CAP` / `CAP_ACK` CRC32C digest, `SET` / `ACK` monotonic generation) |
| Verified Hot-Standby Takeover | `1 RTT` (`SET/ACK`, preserving inner TUN/NAT state and `DedupRing`) |

## License

GNU Affero General Public License v3.0 ([`LICENSE`](LICENSE)).
