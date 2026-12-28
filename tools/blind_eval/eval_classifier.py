#!/usr/bin/env python3
"""Independent Blind Traffic Privacy Evaluation Toolkit for DirectL3 v1.0.

Standalone, dependency-light Python 3 classifier & statistical evaluation engine:
  - Built-in pure-Python PCAP parser (struct: classic pcap LE/BE, us/ns,
    Ethernet + VLAN, Linux SLL/SLL2, Raw IP, BSD loopback, IPv4/IPv6 + TCP +
    TLS record header hints). Zero dependency on scapy or tshark.
  - Session-group flow feature extraction (keeps all N lanes of one logical
    tunnel session grouped under a single session_group_id).
  - Strictly enforced 3-way session-grouped split:
      Train (fit scaler + classifier)
      -> Val (calibrate operating thresholds for target FPRs)
      -> Blind-Test (evaluate ONCE, zero tuning on Blind-Test).
  - Supports scikit-learn RandomForest & GradientBoosting when available, PLUS
    built-in pure-Python fallback models (Gradient-Boosted Decision Stumps +
    L2-regularized Logistic Regression) so `--self-test` and real evaluations
    always run out-of-the-box without third-party packages.
  - Exact Clopper-Pearson one-sided 95% upper confidence bound on FPR (pure
    Python regularized incomplete beta + bisection; cross-compatible with scipy).
"""

from __future__ import annotations

import argparse
import collections
import dataclasses
import json
import math
import os
import random
import shutil
import socket
import struct
import sys
import tempfile
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

# Optional scikit-learn / scipy imports (never required)
try:
    from sklearn.ensemble import (  # type: ignore
        GradientBoostingClassifier as SklearnGBDT,
        RandomForestClassifier as SklearnRF,
    )
    HAS_SKLEARN = True
except Exception:
    SklearnGBDT = None
    SklearnRF = None
    HAS_SKLEARN = False

try:
    from scipy.stats import beta as scipy_beta  # type: ignore
    HAS_SCIPY = True
except Exception:
    scipy_beta = None
    HAS_SCIPY = False


NEGATIVE_CLASS = "normal_https"
KNOWN_CLASSES: Tuple[str, ...] = (
    "normal_https",
    "rfc9484_connect_ip",
    "directl3_perf",
    "directl3_stealth_bucket",
    "directl3_tfc_cbr",
)
FPR_TARGETS: Tuple[float, ...] = (0.05, 0.01, 0.001)
MIN_NEG_FOR_1PCT = 300
MIN_NEG_FOR_01PCT = 2995
LEN_HIST_EDGES: Tuple[int, ...] = (64, 128, 256, 512, 768, 1024, 1280, 1420)


# ==============================================================================
# 1. Exact Clopper-Pearson Confidence Bounds (Pure Python + optional SciPy)
# ==============================================================================

def _betacf(a: float, b: float, x: float) -> float:
    """Evaluate continued fraction for regularized incomplete beta (Lentz method)."""
    max_iter = 200
    eps = 3.0e-14
    fpmin = 1.0e-300

    qab = a + b
    qap = a + 1.0
    qam = a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < fpmin:
        d = fpmin
    d = 1.0 / d
    h = d

    for m in range(1, max_iter + 1):
        m2 = 2 * m
        # Even step
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        h *= d * c

        # Odd step
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < eps:
            break

    return h


def regularized_incomplete_beta(x: float, a: float, b: float) -> float:
    """Compute regularized incomplete beta function I_x(a, b) in pure Python."""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    log_bt = (
        math.lgamma(a + b)
        - math.lgamma(a)
        - math.lgamma(b)
        + a * math.log(x)
        + b * math.log(1.0 - x)
    )
    bt = math.exp(log_bt)
    if x < (a + 1.0) / (a + b + 2.0):
        return bt * _betacf(a, b, x) / a
    return 1.0 - bt * _betacf(b, a, 1.0 - x) / b


def beta_ppf_pure(q: float, a: float, b: float, tol: float = 1e-12) -> float:
    """Compute exact Beta(a, b) quantile via monotonic bisection."""
    if q <= 0.0:
        return 0.0
    if q >= 1.0:
        return 1.0
    lo, hi = 0.0, 1.0
    for _ in range(100):
        mid = 0.5 * (lo + hi)
        cdf = regularized_incomplete_beta(mid, a, b)
        if cdf < q:
            lo = mid
        else:
            hi = mid
        if hi - lo <= tol:
            break
    return 0.5 * (lo + hi)


def clopper_pearson_upper(k: int, n: int, alpha: float = 0.05) -> float:
    """Exact Clopper-Pearson one-sided (1 - alpha) upper confidence bound.

    For k observed successes (false positives) in n independent Bernoulli trials:
      - k == n -> 1.0
      - k == 0 -> 1 - alpha^(1/n)
      - 0 < k < n -> Beta(k + 1, n - k) quantile at (1 - alpha)
    """
    if n <= 0 or k >= n:
        return 1.0
    if k <= 0:
        return 1.0 - math.exp(math.log(alpha) / float(n))
    if HAS_SCIPY and scipy_beta is not None:
        return float(scipy_beta.ppf(1.0 - alpha, k + 1, n - k))
    return beta_ppf_pure(1.0 - alpha, float(k + 1), float(n - k))


def clopper_pearson_two_sided(k: int, n: int, alpha: float = 0.05) -> Tuple[float, float]:
    """Exact Clopper-Pearson two-sided (1 - alpha) confidence interval."""
    if n <= 0:
        return (0.0, 1.0)
    half = alpha / 2.0
    if k <= 0:
        lo = 0.0
    elif HAS_SCIPY and scipy_beta is not None:
        lo = float(scipy_beta.ppf(half, k, n - k + 1))
    else:
        lo = beta_ppf_pure(half, float(k), float(n - k + 1))

    if k >= n:
        hi = 1.0
    elif HAS_SCIPY and scipy_beta is not None:
        hi = float(scipy_beta.ppf(1.0 - half, k + 1, n - k))
    else:
        hi = beta_ppf_pure(1.0 - half, float(k + 1), float(n - k))
    return (lo, hi)


def min_zero_fp_samples(target_fpr: float, alpha: float = 0.05) -> int:
    """Minimum N with k=0 false positives so Clopper-Pearson UCB(1-alpha) <= target_fpr."""
    return int(math.ceil(math.log(alpha) / math.log(1.0 - target_fpr)))


# ==============================================================================
# 2. Pure-Python PCAP Parser & Synthetic PCAP Writer (Zero External Deps)
# ==============================================================================

@dataclasses.dataclass(frozen=True)
class ParsedPacket:
    ts: float
    wire_len: int
    tcp_payload_len: int
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    tcp_flags: int
    tls_records: Tuple[Tuple[int, int], ...]  # (content_type, record_len)


def _extract_tls_record_hints(payload: bytes) -> Tuple[Tuple[int, int], ...]:
    """Extract plausible TLS record (content_type, length) hints from captured TCP bytes."""
    records: List[Tuple[int, int]] = []
    offset = 0
    plen = len(payload)
    while offset + 5 <= plen and len(records) < 8:
        ctype = payload[offset]
        ver = (payload[offset + 1] << 8) | payload[offset + 2]
        rec_len = (payload[offset + 3] << 8) | payload[offset + 4]
        if ctype not in (20, 21, 22, 23):
            break
        if ver not in (0x0300, 0x0301, 0x0302, 0x0303, 0x0304):
            break
        if rec_len <= 0 or rec_len > 16640:
            break
        records.append((ctype, rec_len))
        next_off = offset + 5 + rec_len
        if next_off <= offset or next_off > plen:
            break
        offset = next_off
    return tuple(records)


def _strip_link_layer(raw: bytes, linktype: int) -> Tuple[Optional[int], int]:
    """Return (ethertype_or_ip_ver, l3_offset) for common PCAP link types."""
    n = len(raw)
    if linktype == 1:  # DLT_EN10MB (Ethernet)
        if n < 14:
            return (None, 0)
        ethertype = struct.unpack("!H", raw[12:14])[0]
        off = 14
        # Strip 802.1Q / 802.1ad VLAN tags if present
        while ethertype in (0x8100, 0x88A8) and off + 4 <= n:
            ethertype = struct.unpack("!H", raw[off + 2:off + 4])[0]
            off += 4
        return (ethertype, off)

    if linktype == 113:  # DLT_LINUX_SLL
        if n < 16:
            return (None, 0)
        proto = struct.unpack("!H", raw[14:16])[0]
        return (proto, 16)

    if linktype == 276:  # DLT_LINUX_SLL2
        if n < 20:
            return (None, 0)
        proto = struct.unpack("!H", raw[0:2])[0]
        return (proto, 20)

    if linktype == 101:  # DLT_RAW
        if n < 1:
            return (None, 0)
        ver = raw[0] >> 4
        if ver == 4:
            return (0x0800, 0)
        if ver == 6:
            return (0x86DD, 0)
        return (None, 0)

    if linktype in (0, 108):  # DLT_NULL / DLT_LOOP
        if n < 4:
            return (None, 0)
        # Inspect IP version directly after 4-byte family header
        if n >= 5:
            ver = raw[4] >> 4
            if ver == 4:
                return (0x0800, 4)
            if ver == 6:
                return (0x86DD, 4)
        return (None, 0)

    return (None, 0)


def parse_pcap_file(path: str) -> List[ParsedPacket]:
    """Parse a classic PCAP file in pure Python and return TCP ParsedPackets."""
    packets: List[ParsedPacket] = []
    with open(path, "rb") as f:
        ghdr = f.read(24)
        if len(ghdr) < 24:
            raise ValueError(f"Truncated PCAP global header in {path}")

        magic_raw = ghdr[:4]
        if magic_raw == b"\xd4\xc3\xb2\xa1":
            endian, ts_scale = "<", 1e-6
        elif magic_raw == b"\xa1\xb2\xc3\xd4":
            endian, ts_scale = ">", 1e-6
        elif magic_raw == b"\x4d\x3c\xb2\xa1":
            endian, ts_scale = "<", 1e-9
        elif magic_raw == b"\xa1\xb2\x3c\x4d":
            endian, ts_scale = ">", 1e-9
        else:
            raise ValueError(
                f"Unsupported PCAP magic {magic_raw.hex()} in {path} "
                "(expected classic libpcap format; convert pcapng via editcap -F pcap)."
            )

        _ver_maj, _ver_min, _tz, _sigfigs, _snaplen, linktype = struct.unpack(
            f"{endian}HHiiii", ghdr[4:24]
        )
        pkt_hdr_struct = struct.Struct(f"{endian}IIII")

        while True:
            phdr = f.read(16)
            if not phdr:
                break
            if len(phdr) < 16:
                break
            ts_sec, ts_sub, incl_len, orig_len = pkt_hdr_struct.unpack(phdr)
            raw = f.read(incl_len)
            if len(raw) < incl_len:
                break

            ethertype, l3_off = _strip_link_layer(raw, linktype)
            if ethertype == 0x0800:  # IPv4
                if l3_off + 20 > len(raw):
                    continue
                v_ihl = raw[l3_off]
                if (v_ihl >> 4) != 4:
                    continue
                ihl = (v_ihl & 0x0F) * 4
                if ihl < 20 or l3_off + ihl > len(raw):
                    continue
                ip_total_len = struct.unpack("!H", raw[l3_off + 2:l3_off + 4])[0]
                proto = raw[l3_off + 9]
                if proto != 6:  # TCP only
                    continue
                src_ip = socket.inet_ntop(socket.AF_INET, raw[l3_off + 12:l3_off + 16])
                dst_ip = socket.inet_ntop(socket.AF_INET, raw[l3_off + 16:l3_off + 20])
                l4_off = l3_off + ihl
                l4_wire_len = max(0, ip_total_len - ihl)
            elif ethertype == 0x86DD:  # IPv6 (basic fixed header)
                if l3_off + 40 > len(raw):
                    continue
                if (raw[l3_off] >> 4) != 6:
                    continue
                payload_len = struct.unpack("!H", raw[l3_off + 4:l3_off + 6])[0]
                next_hdr = raw[l3_off + 6]
                if next_hdr != 6:
                    continue
                src_ip = socket.inet_ntop(socket.AF_INET6, raw[l3_off + 8:l3_off + 24])
                dst_ip = socket.inet_ntop(socket.AF_INET6, raw[l3_off + 24:l3_off + 40])
                l4_off = l3_off + 40
                l4_wire_len = payload_len
            else:
                continue

            if l4_off + 20 > len(raw):
                continue
            src_port, dst_port = struct.unpack("!HH", raw[l4_off:l4_off + 4])
            data_off = (raw[l4_off + 12] >> 4) * 4
            if data_off < 20:
                continue
            tcp_flags = raw[l4_off + 13]
            tcp_payload_len = max(0, l4_wire_len - data_off)

            cap_payload_start = l4_off + data_off
            captured_payload = (
                raw[cap_payload_start:] if cap_payload_start < len(raw) else b""
            )
            tls_records = (
                _extract_tls_record_hints(captured_payload)
                if tcp_payload_len > 0 and len(captured_payload) >= 5
                else ()
            )

            ts = float(ts_sec) + float(ts_sub) * ts_scale
            packets.append(
                ParsedPacket(
                    ts=ts,
                    wire_len=int(orig_len),
                    tcp_payload_len=int(tcp_payload_len),
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=int(src_port),
                    dst_port=int(dst_port),
                    tcp_flags=int(tcp_flags),
                    tls_records=tls_records,
                )
            )

    packets.sort(key=lambda p: p.ts)
    return packets


def _build_ipv4_tcp_frame(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    tcp_flags: int,
    payload: bytes,
    wire_payload_len: Optional[int] = None,
    linktype: int = 1,
    vlan_id: Optional[int] = None,
) -> Tuple[bytes, int]:
    """Construct a valid Ethernet/SLL + IPv4 + TCP frame for synthetic self-tests."""
    true_payload_len = len(payload) if wire_payload_len is None else max(len(payload), wire_payload_len)
    ip_total_len = 20 + 20 + true_payload_len

    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        ip_total_len,
        0,
        0x4000,
        64,
        6,
        0,
        socket.inet_pton(socket.AF_INET, src_ip),
        socket.inet_pton(socket.AF_INET, dst_ip),
    )
    tcp_hdr = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        1,
        1,
        5 << 4,
        tcp_flags,
        65535,
        0,
        0,
    )

    if linktype == 1:
        if vlan_id is not None:
            l2 = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb" + struct.pack(
                "!HHH", 0x8100, vlan_id & 0x0FFF, 0x0800
            )
        else:
            l2 = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    elif linktype == 113:
        l2 = struct.pack("!HHH8sH", 0, 1, 6, b"\x00" * 8, 0x0800)
    else:
        raise ValueError(f"Unsupported synthetic linktype {linktype}")

    captured = l2 + ip_hdr + tcp_hdr + payload
    orig_len = len(l2) + ip_total_len
    return (captured, orig_len)


def write_pcap_file(
    path: str,
    frames: Sequence[Tuple[float, bytes, int]],
    linktype: int = 1,
    big_endian: bool = False,
) -> None:
    """Write (timestamp, captured_bytes, orig_len) tuples to a classic PCAP file."""
    endian = ">" if big_endian else "<"
    magic = b"\xa1\xb2\xc3\xd4" if big_endian else b"\xd4\xc3\xb2\xa1"
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "wb") as f:
        f.write(magic)
        f.write(struct.pack(f"{endian}HHiiii", 2, 4, 0, 0, 65535, linktype))
        pkt_struct = struct.Struct(f"{endian}IIII")
        for ts, cap_bytes, orig_len in frames:
            sec = int(ts)
            usec = int(round((ts - sec) * 1_000_000))
            if usec >= 1_000_000:
                sec += 1
                usec -= 1_000_000
            f.write(pkt_struct.pack(sec, max(0, usec), len(cap_bytes), orig_len))
            f.write(cap_bytes)


# ==============================================================================
# 3. Literature Flow Feature Extraction per Session Group
# ==============================================================================

def _quantile(sorted_vals: Sequence[float], q: float) -> float:
    n = len(sorted_vals)
    if n == 0:
        return 0.0
    if n == 1:
        return float(sorted_vals[0])
    pos = q * (n - 1)
    lo = int(math.floor(pos))
    hi = min(n - 1, lo + 1)
    frac = pos - lo
    return float(sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac)


def _mean_std(vals: Sequence[float]) -> Tuple[float, float]:
    n = len(vals)
    if n == 0:
        return (0.0, 0.0)
    mean = sum(vals) / float(n)
    if n == 1:
        return (mean, 0.0)
    var = sum((v - mean) ** 2 for v in vals) / float(n)
    return (mean, math.sqrt(max(0.0, var)))


def _length_histogram(lengths: Sequence[int]) -> Tuple[List[float], float]:
    """Normalized histogram across LEN_HIST_EDGES (+ overflow bin) and Shannon entropy."""
    bins = [0] * (len(LEN_HIST_EDGES) + 1)
    for length in lengths:
        placed = False
        for idx, edge in enumerate(LEN_HIST_EDGES):
            if length <= edge:
                bins[idx] += 1
                placed = True
                break
        if not placed:
            bins[-1] += 1
    total = len(lengths)
    if total == 0:
        return ([0.0] * len(bins), 0.0)
    freqs = [b / float(total) for b in bins]
    entropy = -sum(p * math.log2(p) for p in freqs if p > 0.0)
    return (freqs, entropy)


def _infer_client_ip(
    packets: Sequence[ParsedPacket],
    client_ip: Optional[str],
    server_ip: Optional[str],
) -> Optional[str]:
    if client_ip:
        return client_ip
    if server_ip:
        for p in packets:
            if p.src_ip != server_ip:
                return p.src_ip
            if p.dst_ip != server_ip:
                return p.dst_ip
    # Fall back to earliest TCP SYN without ACK
    for p in packets:
        if (p.tcp_flags & 0x02) and not (p.tcp_flags & 0x10):
            return p.src_ip
    return packets[0].src_ip if packets else None


def _compute_iats(timestamps: Sequence[float]) -> List[float]:
    if len(timestamps) < 2:
        return []
    return [max(0.0, timestamps[i] - timestamps[i - 1]) for i in range(1, len(timestamps))]


def _compute_bursts(
    directions_and_bytes: Sequence[Tuple[int, int]]
) -> Tuple[List[int], List[int], List[int], List[int]]:
    """Compute directional burst packet counts and byte totals."""
    up_pkts: List[int] = []
    up_bytes: List[int] = []
    dn_pkts: List[int] = []
    dn_bytes: List[int] = []
    if not directions_and_bytes:
        return (up_pkts, up_bytes, dn_pkts, dn_bytes)

    cur_dir, cur_b = directions_and_bytes[0]
    cur_n = 1
    for d, b in directions_and_bytes[1:]:
        if d == cur_dir:
            cur_n += 1
            cur_b += b
        else:
            if cur_dir > 0:
                up_pkts.append(cur_n)
                up_bytes.append(cur_b)
            else:
                dn_pkts.append(cur_n)
                dn_bytes.append(cur_b)
            cur_dir, cur_n, cur_b = d, 1, b
    if cur_dir > 0:
        up_pkts.append(cur_n)
        up_bytes.append(cur_b)
    else:
        dn_pkts.append(cur_n)
        dn_bytes.append(cur_b)
    return (up_pkts, up_bytes, dn_pkts, dn_bytes)


def extract_session_features(
    packets: Sequence[ParsedPacket],
    client_ip: Optional[str] = None,
    server_ip: Optional[str] = None,
    inner_payload_bytes: Optional[int] = None,
) -> Tuple[Dict[str, float], Dict[str, float]]:
    """Extract passive outer-WAN flow features and overhead diagnostics per session group.

    Returns:
      (classifier_features, diagnostic_metrics)
      Note: `inner_payload_bytes` is ONLY used in `diagnostic_metrics` to report
      true bandwidth overhead ratio; it is NEVER leaked into `classifier_features`.
    """
    ordered = sorted(packets, key=lambda p: p.ts)
    inferred_client = _infer_client_ip(ordered, client_ip, server_ip)

    flows: Set[Tuple[str, int, str, int]] = set()
    all_ts: List[float] = []
    up_ts: List[float] = []
    dn_ts: List[float] = []
    up_wire_lens: List[int] = []
    dn_wire_lens: List[int] = []
    up_pay_lens: List[int] = []
    dn_pay_lens: List[int] = []
    dir_seq: List[Tuple[int, int]] = []

    tls_pkt_count = 0
    payload_pkt_count = 0
    zero_payload_count = 0
    small_pkt_count = 0
    mtu_pkt_count = 0
    tls_hs_lens: List[int] = []
    tls_app_lens: List[int] = []

    for p in ordered:
        ep_a = (p.src_ip, p.src_port)
        ep_b = (p.dst_ip, p.dst_port)
        canon = (ep_a[0], ep_a[1], ep_b[0], ep_b[1]) if ep_a <= ep_b else (ep_b[0], ep_b[1], ep_a[0], ep_a[1])
        flows.add(canon)

        is_up = (p.src_ip == inferred_client) if inferred_client is not None else True
        all_ts.append(p.ts)
        if is_up:
            up_ts.append(p.ts)
            up_wire_lens.append(p.wire_len)
            if p.tcp_payload_len > 0:
                up_pay_lens.append(p.tcp_payload_len)
                dir_seq.append((1, p.tcp_payload_len))
        else:
            dn_ts.append(p.ts)
            dn_wire_lens.append(p.wire_len)
            if p.tcp_payload_len > 0:
                dn_pay_lens.append(p.tcp_payload_len)
                dir_seq.append((-1, p.tcp_payload_len))

        if p.wire_len <= 80:
            small_pkt_count += 1
        if p.wire_len >= 1350:
            mtu_pkt_count += 1
        if p.tcp_payload_len == 0:
            zero_payload_count += 1
        else:
            payload_pkt_count += 1
            if p.tls_records:
                tls_pkt_count += 1
                for ctype, rlen in p.tls_records:
                    if ctype == 22:
                        tls_hs_lens.append(rlen)
                    elif ctype == 23:
                        tls_app_lens.append(rlen)

    total_pkts = len(ordered)
    up_pkts = len(up_wire_lens)
    dn_pkts = len(dn_wire_lens)
    up_wire_bytes = sum(up_wire_lens)
    dn_wire_bytes = sum(dn_wire_lens)
    total_wire_bytes = up_wire_bytes + dn_wire_bytes
    up_pay_bytes = sum(up_pay_lens)
    dn_pay_bytes = sum(dn_pay_lens)
    total_pay_bytes = up_pay_bytes + dn_pay_bytes

    duration = (all_ts[-1] - all_ts[0]) if len(all_ts) >= 2 else 0.0
    safe_dur = max(duration, 1e-3)

    feats: Dict[str, float] = {
        "num_tcp_flows": float(len(flows)),
        "total_packets": float(total_pkts),
        "up_packets": float(up_pkts),
        "down_packets": float(dn_pkts),
        "up_pkt_ratio": float(up_pkts) / float(max(1, total_pkts)),
        "up_down_pkt_ratio": float(up_pkts) / float(max(1, dn_pkts)),
        "total_wire_bytes": float(total_wire_bytes),
        "up_wire_bytes": float(up_wire_bytes),
        "down_wire_bytes": float(dn_wire_bytes),
        "up_byte_ratio": float(up_wire_bytes) / float(max(1, total_wire_bytes)),
        "up_down_byte_ratio": float(up_wire_bytes) / float(max(1, dn_wire_bytes)),
        "total_payload_bytes": float(total_pay_bytes),
        "wire_to_payload_overhead": float(total_wire_bytes) / float(max(1, total_pay_bytes)),
        "flow_duration_sec": float(duration),
        "packets_per_sec": float(total_pkts) / safe_dur,
        "bytes_per_sec": float(total_wire_bytes) / safe_dur,
        "zero_payload_pkt_frac": float(zero_payload_count) / float(max(1, total_pkts)),
        "small_pkt_frac_le80": float(small_pkt_count) / float(max(1, total_pkts)),
        "mtu_pkt_frac_ge1350": float(mtu_pkt_count) / float(max(1, total_pkts)),
    }

    # Directional packet-length histograms & entropy
    up_hist, up_ent = _length_histogram(up_wire_lens)
    dn_hist, dn_ent = _length_histogram(dn_wire_lens)
    for idx, val in enumerate(up_hist):
        feats[f"up_len_hist_{idx}"] = val
    for idx, val in enumerate(dn_hist):
        feats[f"dn_len_hist_{idx}"] = val
    feats["up_len_hist_entropy"] = up_ent
    feats["dn_len_hist_entropy"] = dn_ent

    # Directional payload-length quantiles & dispersion
    for prefix, lens in (("up_pay", up_pay_lens), ("dn_pay", dn_pay_lens)):
        s_lens = sorted(float(x) for x in lens)
        m, sd = _mean_std(s_lens)
        feats[f"{prefix}_mean"] = m
        feats[f"{prefix}_std"] = sd
        for q_name, q_val in (("p10", 0.10), ("p25", 0.25), ("p50", 0.50), ("p75", 0.75), ("p90", 0.90), ("p95", 0.95)):
            feats[f"{prefix}_{q_name}"] = _quantile(s_lens, q_val)

    # TLS record length hints
    feats["tls_pkt_frac"] = float(tls_pkt_count) / float(max(1, payload_pkt_count))
    feats["tls_hs_count"] = float(len(tls_hs_lens))
    feats["tls_hs_max_len"] = float(max(tls_hs_lens)) if tls_hs_lens else 0.0
    feats["tls_app_count"] = float(len(tls_app_lens))
    s_tls_app = sorted(float(x) for x in tls_app_lens)
    tls_m, tls_sd = _mean_std(s_tls_app)
    feats["tls_app_mean"] = tls_m
    feats["tls_app_std"] = tls_sd
    feats["tls_app_p25"] = _quantile(s_tls_app, 0.25)
    feats["tls_app_p50"] = _quantile(s_tls_app, 0.50)
    feats["tls_app_p75"] = _quantile(s_tls_app, 0.75)
    feats["tls_app_p90"] = _quantile(s_tls_app, 0.90)
    if tls_app_lens:
        bucket_counts = collections.Counter(r // 32 for r in tls_app_lens)
        top3 = sum(cnt for _, cnt in bucket_counts.most_common(3))
        feats["tls_app_top3_bucket_conc"] = float(top3) / float(len(tls_app_lens))
    else:
        feats["tls_app_top3_bucket_conc"] = 0.0

    # Inter-arrival time (IAT) quantiles & regularity
    all_iats = sorted(_compute_iats(all_ts))
    up_iats = sorted(_compute_iats(up_ts))
    dn_iats = sorted(_compute_iats(dn_ts))

    all_iat_m, all_iat_sd = _mean_std(all_iats)
    feats["iat_all_mean"] = all_iat_m
    feats["iat_all_std"] = all_iat_sd
    feats["iat_all_cv"] = all_iat_sd / max(all_iat_m, 1e-6) if all_iats else 0.0
    for q_name, q_val in (("p10", 0.10), ("p25", 0.25), ("p50", 0.50), ("p75", 0.75), ("p90", 0.90), ("p95", 0.95)):
        feats[f"iat_all_{q_name}"] = _quantile(all_iats, q_val)
    feats["iat_lt2ms_frac"] = (
        float(sum(1 for x in all_iats if x < 0.002)) / float(len(all_iats))
        if all_iats else 0.0
    )
    feats["iat_gt200ms_frac"] = (
        float(sum(1 for x in all_iats if x > 0.200)) / float(len(all_iats))
        if all_iats else 0.0
    )

    for prefix, iats in (("iat_up", up_iats), ("iat_dn", dn_iats)):
        m, sd = _mean_std(iats)
        feats[f"{prefix}_p50"] = _quantile(iats, 0.50)
        feats[f"{prefix}_p90"] = _quantile(iats, 0.90)
        feats[f"{prefix}_cv"] = sd / max(m, 1e-6) if iats else 0.0

    # Burst lengths
    up_bp, up_bb, dn_bp, dn_bb = _compute_bursts(dir_seq)
    s_up_bp = sorted(float(x) for x in up_bp)
    s_dn_bp = sorted(float(x) for x in dn_bp)
    feats["up_burst_pkt_mean"] = _mean_std(s_up_bp)[0]
    feats["up_burst_pkt_p90"] = _quantile(s_up_bp, 0.90)
    feats["up_burst_pkt_max"] = float(max(up_bp)) if up_bp else 0.0
    feats["up_burst_bytes_mean"] = _mean_std([float(x) for x in up_bb])[0]
    feats["dn_burst_pkt_mean"] = _mean_std(s_dn_bp)[0]
    feats["dn_burst_pkt_p90"] = _quantile(s_dn_bp, 0.90)
    feats["dn_burst_pkt_max"] = float(max(dn_bp)) if dn_bp else 0.0
    feats["dn_burst_bytes_mean"] = _mean_std([float(x) for x in dn_bb])[0]
    feats["bursts_per_sec"] = float(len(up_bp) + len(dn_bp)) / safe_dur

    # Overhead diagnostic (never fed as classifier feature)
    total_overhead_ratio = (
        float(total_wire_bytes) / float(inner_payload_bytes)
        if inner_payload_bytes is not None and inner_payload_bytes > 0
        else float(total_wire_bytes) / float(max(1, total_pay_bytes))
    )
    diagnostics = {
        "total_wire_bytes": float(total_wire_bytes),
        "total_payload_bytes": float(total_pay_bytes),
        "inner_payload_bytes": float(inner_payload_bytes) if inner_payload_bytes is not None else -1.0,
        "total_overhead_ratio": total_overhead_ratio,
        "has_inner_ground_truth": 1.0 if (inner_payload_bytes is not None and inner_payload_bytes > 0) else 0.0,
    }
    return (feats, diagnostics)


# ==============================================================================
# 4. Dataset Loading & Strict 3-Way Session-Grouped Split (Anti-Leakage)
# ==============================================================================

@dataclasses.dataclass
class SessionSample:
    session_group_id: str
    window: str
    label_class: str
    is_tunnel: bool
    features: Dict[str, float]
    diagnostics: Dict[str, float]
    pcap_files: Tuple[str, ...]


def load_dataset_from_manifest(manifest_path: str) -> List[SessionSample]:
    """Load manifest.jsonl, merge any multi-pcap records sharing a session_group_id."""
    base_dir = os.path.dirname(os.path.abspath(manifest_path))
    grouped_rows: Dict[str, List[Dict[str, Any]]] = collections.defaultdict(list)

    with open(manifest_path, "r", encoding="utf-8") as f:
        for line_no, raw_line in enumerate(f, start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON on line {line_no} of {manifest_path}: {exc}") from exc
            gid = str(rec.get("session_group_id", "")).strip()
            if not gid:
                raise ValueError(f"Missing session_group_id on line {line_no} of {manifest_path}")
            grouped_rows[gid].append(rec)

    if not grouped_rows:
        raise ValueError(f"Manifest {manifest_path} contains zero sessions.")

    samples: List[SessionSample] = []
    for gid in sorted(grouped_rows.keys()):
        rows = grouped_rows[gid]
        windows = {str(r["window"]) for r in rows}
        classes = {str(r["label_class"]) for r in rows}
        if len(windows) != 1 or len(classes) != 1:
            raise ValueError(
                f"Inconsistent window/label_class within session_group_id={gid}: "
                f"windows={windows}, classes={classes}"
            )
        window = next(iter(windows))
        label_class = next(iter(classes))
        is_tunnel = bool(rows[0].get("is_tunnel", label_class != NEGATIVE_CLASS))
        client_ip = next((r.get("client_ip") for r in rows if r.get("client_ip")), None)
        server_ip = next((r.get("server_ip") for r in rows if r.get("server_ip")), None)

        inner_vals = [
            int(r["inner_payload_bytes"])
            for r in rows
            if r.get("inner_payload_bytes") is not None and int(r["inner_payload_bytes"]) > 0
        ]
        inner_payload_bytes = sum(inner_vals) if inner_vals else None

        all_packets: List[ParsedPacket] = []
        pcap_paths: List[str] = []
        for r in rows:
            rel_or_abs = str(r["pcap_file"])
            pcap_path = (
                rel_or_abs
                if os.path.isabs(rel_or_abs)
                else os.path.join(base_dir, rel_or_abs)
            )
            pcap_paths.append(pcap_path)
            all_packets.extend(parse_pcap_file(pcap_path))

        feats, diag = extract_session_features(
            all_packets,
            client_ip=client_ip,
            server_ip=server_ip,
            inner_payload_bytes=inner_payload_bytes,
        )
        samples.append(
            SessionSample(
                session_group_id=gid,
                window=window,
                label_class=label_class,
                is_tunnel=is_tunnel,
                features=feats,
                diagnostics=diag,
                pcap_files=tuple(pcap_paths),
            )
        )
    return samples


def split_three_way_grouped(
    samples: Sequence[SessionSample],
    train_windows: Optional[Sequence[str]] = None,
    val_windows: Optional[Sequence[str]] = None,
    test_windows: Optional[Sequence[str]] = None,
    allow_single_window: bool = False,
    seed: int = 42,
) -> Tuple[List[SessionSample], List[SessionSample], List[SessionSample], List[str]]:
    """Enforce strict 3-way Train / Val / Blind-Test split grouped by session_group_id."""
    warnings: List[str] = []
    present_windows = sorted({s.window for s in samples})

    if train_windows or val_windows or test_windows:
        tw = set(train_windows or ())
        vw = set(val_windows or ())
        ew = set(test_windows or ())
        if (tw & vw) or (tw & ew) or (vw & ew):
            raise ValueError("Train/Val/Test window sets must be strictly disjoint.")
        train = [s for s in samples if s.window in tw]
        val = [s for s in samples if s.window in vw]
        test = [s for s in samples if s.window in ew]
    elif {"window_train", "window_val", "window_test"}.issubset(set(present_windows)):
        train = [s for s in samples if s.window == "window_train"]
        val = [s for s in samples if s.window == "window_val"]
        test = [s for s in samples if s.window == "window_test"]
    elif len(present_windows) >= 3:
        # Use sorted windows: first N-2 for train, second-to-last for val, last for blind-test
        tw = set(present_windows[:-2])
        vw = {present_windows[-2]}
        ew = {present_windows[-1]}
        warnings.append(
            f"Auto-assigned windows -> Train={sorted(tw)}, Val={sorted(vw)}, Test={sorted(ew)}."
        )
        train = [s for s in samples if s.window in tw]
        val = [s for s in samples if s.window in vw]
        test = [s for s in samples if s.window in ew]
    elif len(present_windows) == 2:
        # Hold out entire later window for Blind-Test; group-split earlier window 70/30 into Train/Val
        earlier, later = present_windows[0], present_windows[1]
        warnings.append(
            f"Only 2 distinct time windows detected ({earlier}, {later}). Holding out '{later}' "
            f"exclusively as Blind-Test and stratified session-group splitting '{earlier}' (70/30) "
            "into Train/Val. For full temporal isolation across all 3 splits, capture 3 windows."
        )
        test = [s for s in samples if s.window == later]
        earlier_samples = [s for s in samples if s.window == earlier]
        rng = random.Random(seed)
        train, val = [], []
        by_cls: Dict[str, List[SessionSample]] = collections.defaultdict(list)
        for s in earlier_samples:
            by_cls[s.label_class].append(s)
        for cls in sorted(by_cls.keys()):
            items = list(by_cls[cls])
            rng.shuffle(items)
            n_val = max(1, int(round(0.30 * len(items))))
            val.extend(items[:n_val])
            train.extend(items[n_val:])
    else:
        if not allow_single_window:
            raise ValueError(
                f"Only {len(present_windows)} capture window found ({present_windows}). "
                "Refusing split due to temporal leakage risk. Capture >= 2 distinct time "
                "windows (recommended: window_train, window_val, window_test) or pass "
                "--allow-single-window for exploratory debugging only."
            )
        warnings.append(
            "TEMPORAL LEAKAGE WARNING: --allow-single-window enabled; Train/Val/Test share "
            "the same capture window (grouped only by session_group_id)."
        )
        rng = random.Random(seed)
        train, val, test = [], [], []
        by_cls = collections.defaultdict(list)
        for s in samples:
            by_cls[s.label_class].append(s)
        for cls in sorted(by_cls.keys()):
            items = list(by_cls[cls])
            rng.shuffle(items)
            n = len(items)
            n_val = max(1, int(round(0.20 * n)))
            n_test = max(1, int(round(0.30 * n)))
            test.extend(items[:n_test])
            val.extend(items[n_test:n_test + n_val])
            train.extend(items[n_test + n_val:])

    # Hard anti-leakage assertions on session_group_id disjointness
    train_ids = {s.session_group_id for s in train}
    val_ids = {s.session_group_id for s in val}
    test_ids = {s.session_group_id for s in test}
    if (train_ids & val_ids) or (train_ids & test_ids) or (val_ids & test_ids):
        raise AssertionError("CRITICAL LEAKAGE DETECTED: session_group_id shared across splits!")
    if not train or not val or not test:
        raise ValueError(
            f"Empty split detected: len(train)={len(train)}, len(val)={len(val)}, len(test)={len(test)}"
        )
    return (train, val, test, warnings)


# ==============================================================================
# 5. Classifiers: scikit-learn + Pure-Python Fallbacks
# ==============================================================================

class PureStandardScaler:
    """Zero-dependency feature standardizer fit strictly on Train."""

    def __init__(self) -> None:
        self.means: List[float] = []
        self.stds: List[float] = []

    def fit(self, X: Sequence[Sequence[float]]) -> "PureStandardScaler":
        n = len(X)
        d = len(X[0])
        self.means = [0.0] * d
        self.stds = [1.0] * d
        for j in range(d):
            col_sum = sum(row[j] for row in X)
            mean = col_sum / float(n)
            var = sum((row[j] - mean) ** 2 for row in X) / float(n)
            self.means[j] = mean
            self.stds[j] = math.sqrt(var) if var > 1e-18 else 1.0
        return self

    def transform(self, X: Sequence[Sequence[float]]) -> List[List[float]]:
        out: List[List[float]] = []
        means = self.means
        stds = self.stds
        for row in X:
            out.append([(row[j] - means[j]) / stds[j] for j in range(len(means))])
        return out


def _sigmoid(z: float) -> float:
    if z >= 0.0:
        ez = math.exp(-min(z, 60.0))
        return 1.0 / (1.0 + ez)
    ez = math.exp(max(z, -60.0))
    return ez / (1.0 + ez)


class PureLogisticRegression:
    """Class-balanced L2-regularized Logistic Regression in pure Python (Adam)."""

    name = "PureLogisticRegression"

    def __init__(self, l2: float = 0.05, epochs: int = 250, lr: float = 0.08, seed: int = 42) -> None:
        self.l2 = l2
        self.epochs = epochs
        self.lr = lr
        self.seed = seed
        self.scaler = PureStandardScaler()
        self.weights: List[float] = []
        self.bias: float = 0.0
        self.feature_importances_: List[float] = []

    def fit(self, X: Sequence[Sequence[float]], y: Sequence[int]) -> "PureLogisticRegression":
        Xs = self.scaler.fit(X).transform(X)
        n = len(Xs)
        d = len(Xs[0])
        n_pos = sum(1 for v in y if v == 1)
        n_neg = n - n_pos
        w_pos = float(n) / float(2 * max(1, n_pos))
        w_neg = float(n) / float(2 * max(1, n_neg))
        sample_w = [w_pos if yi == 1 else w_neg for yi in y]

        w = [0.0] * d
        b = 0.0
        m_w = [0.0] * d
        v_w = [0.0] * d
        m_b = 0.0
        v_b = 0.0
        beta1, beta2, eps = 0.9, 0.999, 1e-8

        for t in range(1, self.epochs + 1):
            grad_w = [0.0] * d
            grad_b = 0.0
            for i in range(n):
                xi = Xs[i]
                z = b + sum(w[j] * xi[j] for j in range(d))
                p = _sigmoid(z)
                err = (p - float(y[i])) * sample_w[i]
                grad_b += err
                for j in range(d):
                    grad_w[j] += err * xi[j]

            inv_n = 1.0 / float(n)
            grad_b *= inv_n
            for j in range(d):
                grad_w[j] = grad_w[j] * inv_n + self.l2 * w[j]

            b1_corr = 1.0 - beta1 ** t
            b2_corr = 1.0 - beta2 ** t
            m_b = beta1 * m_b + (1.0 - beta1) * grad_b
            v_b = beta2 * v_b + (1.0 - beta2) * (grad_b * grad_b)
            b -= self.lr * (m_b / b1_corr) / (math.sqrt(v_b / b2_corr) + eps)

            for j in range(d):
                gj = grad_w[j]
                m_w[j] = beta1 * m_w[j] + (1.0 - beta1) * gj
                v_w[j] = beta2 * v_w[j] + (1.0 - beta2) * (gj * gj)
                w[j] -= self.lr * (m_w[j] / b1_corr) / (math.sqrt(v_w[j] / b2_corr) + eps)

        self.weights = w
        self.bias = b
        total_abs = sum(abs(wj) for wj in w) or 1.0
        self.feature_importances_ = [abs(wj) / total_abs for wj in w]
        return self

    def predict_proba(self, X: Sequence[Sequence[float]]) -> List[float]:
        Xs = self.scaler.transform(X)
        w = self.weights
        b = self.bias
        d = len(w)
        return [_sigmoid(b + sum(w[j] * row[j] for j in range(d))) for row in Xs]


class PureGradientBoostedStumps:
    """Non-linear Gradient-Boosted Decision-Stump Ensemble in pure Python."""

    name = "PureGradientBoostedStumps"

    def __init__(
        self,
        n_estimators: int = 50,
        learning_rate: float = 0.15,
        max_thresholds: int = 12,
        reg_lambda: float = 1.5,
        colsample: float = 0.65,
        seed: int = 42,
    ) -> None:
        self.n_estimators = n_estimators
        self.learning_rate = learning_rate
        self.max_thresholds = max_thresholds
        self.reg_lambda = reg_lambda
        self.colsample = colsample
        self.seed = seed
        self.base_score: float = 0.0
        self.stumps: List[Tuple[int, float, float, float]] = []  # (feat_idx, thresh, left_val, right_val)
        self.feature_importances_: List[float] = []

    def fit(self, X: Sequence[Sequence[float]], y: Sequence[int]) -> "PureGradientBoostedStumps":
        rng = random.Random(self.seed)
        n = len(X)
        d = len(X[0])
        n_pos = sum(1 for v in y if v == 1)
        n_neg = n - n_pos
        w_pos = float(n) / float(2 * max(1, n_pos))
        w_neg = float(n) / float(2 * max(1, n_neg))
        sample_w = [w_pos if yi == 1 else w_neg for yi in y]

        # Precompute candidate quantile thresholds per feature
        candidates: List[List[float]] = []
        for j in range(d):
            vals = sorted({row[j] for row in X})
            if len(vals) <= 1:
                candidates.append([])
            elif len(vals) <= self.max_thresholds + 1:
                candidates.append([0.5 * (vals[k] + vals[k + 1]) for k in range(len(vals) - 1)])
            else:
                step = (len(vals) - 1) / float(self.max_thresholds + 1)
                thresh = []
                for k in range(1, self.max_thresholds + 1):
                    idx = int(round(k * step))
                    thresh.append(vals[min(len(vals) - 1, max(0, idx))])
                candidates.append(sorted(set(thresh)))

        # Pre-transpose columns for fast inner loop
        cols = [[X[i][j] for i in range(n)] for j in range(d)]

        # Initialize log-odds with weighted prior
        weighted_pos = sum(sample_w[i] for i in range(n) if y[i] == 1)
        weighted_tot = sum(sample_w)
        prior = min(1.0 - 1e-6, max(1e-6, weighted_pos / max(weighted_tot, 1e-9)))
        self.base_score = math.log(prior / (1.0 - prior))

        raw_scores = [self.base_score] * n
        self.stumps = []
        gains = [0.0] * d
        lam = self.reg_lambda
        feat_indices = list(range(d))
        n_sub_feats = max(1, int(round(d * self.colsample)))

        for _ in range(self.n_estimators):
            # Newton-Raphson gradient g_i and hessian h_i for weighted log-loss
            g = [0.0] * n
            h = [0.0] * n
            total_g = 0.0
            total_h = 0.0
            for i in range(n):
                p = _sigmoid(raw_scores[i])
                sw = sample_w[i]
                gi = (p - float(y[i])) * sw
                hi = max(p * (1.0 - p), 1e-6) * sw
                g[i] = gi
                h[i] = hi
                total_g += gi
                total_h += hi

            parent_score = (total_g * total_g) / (total_h + lam)
            best_gain = 0.0
            best_stump: Optional[Tuple[int, float, float, float]] = None

            sub_feats = (
                rng.sample(feat_indices, n_sub_feats)
                if n_sub_feats < d
                else feat_indices
            )

            for j in sub_feats:
                col = cols[j]
                for thr in candidates[j]:
                    gl = 0.0
                    hl = 0.0
                    for i in range(n):
                        if col[i] <= thr:
                            gl += g[i]
                            hl += h[i]
                    gr = total_g - gl
                    hr = total_h - hl
                    if hl < 1e-6 or hr < 1e-6:
                        continue
                    gain = (
                        (gl * gl) / (hl + lam)
                        + (gr * gr) / (hr + lam)
                        - parent_score
                    )
                    if gain > best_gain:
                        best_gain = gain
                        left_val = -gl / (hl + lam)
                        right_val = -gr / (hr + lam)
                        best_stump = (j, thr, left_val, right_val)

            if best_stump is None or best_gain <= 1e-9:
                break

            feat_idx, thr, lval, rval = best_stump
            self.stumps.append(best_stump)
            gains[feat_idx] += best_gain
            col = cols[feat_idx]
            lr = self.learning_rate
            for i in range(n):
                raw_scores[i] += lr * (lval if col[i] <= thr else rval)

        total_gain = sum(gains) or 1.0
        self.feature_importances_ = [v / total_gain for v in gains]
        return self

    def predict_proba(self, X: Sequence[Sequence[float]]) -> List[float]:
        out: List[float] = []
        base = self.base_score
        stumps = self.stumps
        lr = self.learning_rate
        for row in X:
            s = base
            for feat_idx, thr, lval, rval in stumps:
                s += lr * (lval if row[feat_idx] <= thr else rval)
            out.append(_sigmoid(s))
        return out


class SklearnModelAdapter:
    """Thin wrapper for scikit-learn RandomForest / GradientBoosting classifiers."""

    def __init__(self, name: str, estimator: Any) -> None:
        self.name = name
        self.estimator = estimator
        self.feature_importances_: List[float] = []

    def fit(self, X: Sequence[Sequence[float]], y: Sequence[int]) -> "SklearnModelAdapter":
        self.estimator.fit(X, y)
        if hasattr(self.estimator, "feature_importances_"):
            self.feature_importances_ = [float(v) for v in self.estimator.feature_importances_]
        else:
            self.feature_importances_ = [0.0] * len(X[0])
        return self

    def predict_proba(self, X: Sequence[Sequence[float]]) -> List[float]:
        probs = self.estimator.predict_proba(X)
        return [float(row[1]) for row in probs]


def build_models(mode: str, seed: int) -> List[Callable[[], Any]]:
    """Return factory callables for requested model suite."""
    factories: List[Callable[[], Any]] = []
    if mode in ("auto", "sklearn", "all") and HAS_SKLEARN:
        factories.append(
            lambda: SklearnModelAdapter(
                "RandomForest(sklearn)",
                SklearnRF(
                    n_estimators=200,
                    max_depth=12,
                    min_samples_leaf=2,
                    class_weight="balanced",
                    random_state=seed,
                ),
            )
        )
        factories.append(
            lambda: SklearnModelAdapter(
                "GradientBoosting(sklearn)",
                SklearnGBDT(
                    n_estimators=150,
                    max_depth=3,
                    learning_rate=0.05,
                    random_state=seed,
                ),
            )
        )
    elif mode == "sklearn" and not HAS_SKLEARN:
        raise RuntimeError("--models sklearn requested, but scikit-learn is not installed.")

    if mode in ("pure", "all") or (mode == "auto" and not HAS_SKLEARN):
        factories.append(lambda: PureGradientBoostedStumps(n_estimators=55, seed=seed))
        factories.append(lambda: PureLogisticRegression(l2=0.05, epochs=220, seed=seed))

    return factories


# ==============================================================================
# 6. Metrics, Val Threshold Calibration & Single-Shot Blind-Test Evaluation
# ==============================================================================

def compute_roc_auc(y_true: Sequence[int], y_scores: Sequence[float]) -> float:
    """Exact ROC-AUC via Mann-Whitney U rank sum with tie handling."""
    pairs = sorted(zip(y_scores, y_true), key=lambda x: x[0])
    n_pos = sum(1 for _, y in pairs if y == 1)
    n_neg = len(pairs) - n_pos
    if n_pos == 0 or n_neg == 0:
        return float("nan")

    rank_sum_pos = 0.0
    i = 0
    n = len(pairs)
    while i < n:
        j = i
        while j + 1 < n and pairs[j + 1][0] == pairs[i][0]:
            j += 1
        avg_rank = 0.5 * (i + j) + 1.0  # 1-indexed average rank for ties
        pos_in_tie = sum(1 for k in range(i, j + 1) if pairs[k][1] == 1)
        rank_sum_pos += pos_in_tie * avg_rank
        i = j + 1

    u_stat = rank_sum_pos - (n_pos * (n_pos + 1) / 2.0)
    return u_stat / float(n_pos * n_neg)


def compute_pr_auc(y_true: Sequence[int], y_scores: Sequence[float]) -> float:
    """Average Precision (step-function PR-AUC)."""
    n_pos = sum(1 for y in y_true if y == 1)
    if n_pos == 0:
        return float("nan")
    pairs = sorted(zip(y_scores, y_true), key=lambda x: x[0], reverse=True)
    tp = 0
    ap = 0.0
    for idx, (_, y) in enumerate(pairs, start=1):
        if y == 1:
            tp += 1
            ap += tp / float(idx)
    return ap / float(n_pos)


def calibrate_threshold_on_val(
    val_neg_scores: Sequence[float], target_fpr: float
) -> Tuple[float, float, bool]:
    """Choose decision threshold using ONLY validation negative scores.

    Returns (threshold, achieved_val_fpr, val_underpowered).
    Predictions are positive when score >= threshold.
    """
    n_val = len(val_neg_scores)
    if n_val == 0:
        return (1.0, 0.0, True)

    sorted_desc = sorted(val_neg_scores, reverse=True)
    max_allowed_fp = int(math.floor(target_fpr * n_val))
    underpowered = n_val < int(math.ceil(1.0 / target_fpr))

    if max_allowed_fp <= 0:
        threshold = sorted_desc[0] + 1e-12
    elif max_allowed_fp >= n_val:
        threshold = sorted_desc[-1] - 1e-12
    else:
        hi = sorted_desc[max_allowed_fp - 1]
        lo = sorted_desc[max_allowed_fp]
        if hi > lo:
            threshold = 0.5 * (hi + lo)
        else:
            # Handle ties conservatively so val FPR never exceeds target_fpr
            threshold = hi + 1e-12

    val_fp = sum(1 for s in val_neg_scores if s >= threshold)
    return (threshold, float(val_fp) / float(n_val), underpowered)


def evaluate_binary_task(
    task_name: str,
    model_factory: Callable[[], Any],
    feature_names: Sequence[str],
    train_samples: Sequence[SessionSample],
    val_samples: Sequence[SessionSample],
    test_samples: Sequence[SessionSample],
    positive_classes: Set[str],
    fpr_targets: Sequence[float] = FPR_TARGETS,
) -> Dict[str, Any]:
    """Fit on Train, calibrate FPR thresholds on Val, evaluate ONCE on Blind-Test."""

    def _to_xy(subset: Sequence[SessionSample]) -> Tuple[List[List[float]], List[int]]:
        X: List[List[float]] = []
        y: List[int] = []
        for s in subset:
            if s.label_class == NEGATIVE_CLASS:
                X.append([s.features[k] for k in feature_names])
                y.append(0)
            elif s.label_class in positive_classes:
                X.append([s.features[k] for k in feature_names])
                y.append(1)
        return (X, y)

    X_train, y_train = _to_xy(train_samples)
    X_val, y_val = _to_xy(val_samples)
    X_test, y_test = _to_xy(test_samples)

    if sum(y_train) == 0 or sum(y_train) == len(y_train):
        raise ValueError(f"Task '{task_name}' Train split lacks both classes.")
    if sum(y_val) == 0 or sum(y_val) == len(y_val):
        raise ValueError(f"Task '{task_name}' Val split lacks both classes.")
    if sum(y_test) == 0 or sum(y_test) == len(y_test):
        raise ValueError(f"Task '{task_name}' Blind-Test split lacks both classes.")

    model = model_factory()
    model.fit(X_train, y_train)

    val_scores = model.predict_proba(X_val)
    val_neg_scores = [s for s, yi in zip(val_scores, y_val) if yi == 0]

    # Single-shot Blind-Test inference (thresholds fixed strictly from Val)
    test_scores = model.predict_proba(X_test)
    roc_auc = compute_roc_auc(y_test, test_scores)
    pr_auc = compute_pr_auc(y_test, test_scores)

    n_test_pos = sum(1 for yi in y_test if yi == 1)
    n_test_neg = len(y_test) - n_test_pos

    operating_points: List[Dict[str, Any]] = []
    for target_fpr in fpr_targets:
        thr, val_fpr, val_underpowered = calibrate_threshold_on_val(val_neg_scores, target_fpr)
        tp = sum(1 for s, yi in zip(test_scores, y_test) if yi == 1 and s >= thr)
        fp = sum(1 for s, yi in zip(test_scores, y_test) if yi == 0 and s >= thr)
        tpr = float(tp) / float(n_test_pos)
        fpr = float(fp) / float(n_test_neg)
        fpr_ucb95 = clopper_pearson_upper(fp, n_test_neg, alpha=0.05)
        tpr_ci_lo, tpr_ci_hi = clopper_pearson_two_sided(tp, n_test_pos, alpha=0.05)

        operating_points.append(
            {
                "target_fpr": target_fpr,
                "val_threshold": round(thr, 6),
                "val_achieved_fpr": round(val_fpr, 6),
                "val_underpowered_for_target": val_underpowered,
                "test_tp": tp,
                "test_n_pos": n_test_pos,
                "test_tpr": round(tpr, 6),
                "test_tpr_ci95": [round(tpr_ci_lo, 6), round(tpr_ci_hi, 6)],
                "test_fp": fp,
                "test_n_neg": n_test_neg,
                "test_fpr": round(fpr, 6),
                "test_fpr_clopper_pearson_ucb95": round(fpr_ucb95, 6),
                "certifies_target_fpr_95": bool(fpr_ucb95 <= target_fpr),
            }
        )

    # Top feature importances for diagnostic transparency
    importances = getattr(model, "feature_importances_", [])
    top_features = sorted(
        zip(feature_names, importances), key=lambda kv: kv[1], reverse=True
    )[:5]

    pos_test_samples = [s for s in test_samples if s.label_class in positive_classes]
    mean_overhead = _mean_std([s.diagnostics["total_overhead_ratio"] for s in pos_test_samples])[0]

    return {
        "task": task_name,
        "model": model.name,
        "positive_classes": sorted(positive_classes),
        "counts": {
            "train_pos": sum(y_train),
            "train_neg": len(y_train) - sum(y_train),
            "val_pos": sum(y_val),
            "val_neg": len(y_val) - sum(y_val),
            "test_pos": n_test_pos,
            "test_neg": n_test_neg,
        },
        "test_roc_auc": round(roc_auc, 6),
        "test_pr_auc": round(pr_auc, 6),
        "mean_total_overhead_ratio": round(mean_overhead, 4),
        "operating_points": operating_points,
        "top_features": [{"feature": f, "importance": round(imp, 4)} for f, imp in top_features],
    }


def run_full_evaluation(
    samples: Sequence[SessionSample],
    model_mode: str = "auto",
    train_windows: Optional[Sequence[str]] = None,
    val_windows: Optional[Sequence[str]] = None,
    test_windows: Optional[Sequence[str]] = None,
    allow_single_window: bool = False,
    seed: int = 42,
) -> Dict[str, Any]:
    """Run complete 3-way session-grouped evaluation across all present tunnel classes."""
    train, val, test, split_warnings = split_three_way_grouped(
        samples,
        train_windows=train_windows,
        val_windows=val_windows,
        test_windows=test_windows,
        allow_single_window=allow_single_window,
        seed=seed,
    )

    feature_names = sorted(train[0].features.keys())
    present_pos_classes = sorted(
        {
            s.label_class
            for s in train
            if s.label_class != NEGATIVE_CLASS
        }
        & {s.label_class for s in val if s.label_class != NEGATIVE_CLASS}
        & {s.label_class for s in test if s.label_class != NEGATIVE_CLASS}
    )

    test_neg_count = sum(1 for s in test if s.label_class == NEGATIVE_CLASS)
    zero_fp_ucb95 = clopper_pearson_upper(0, test_neg_count, alpha=0.05)

    stat_warnings = list(split_warnings)

    factories = build_models(model_mode, seed=seed)
    tasks: List[Tuple[str, Set[str]]] = [
        (f"{cls}_vs_{NEGATIVE_CLASS}", {cls}) for cls in present_pos_classes
    ]
    if len(present_pos_classes) > 1:
        tasks.append((f"all_tunnels_vs_{NEGATIVE_CLASS}", set(present_pos_classes)))

    results: List[Dict[str, Any]] = []
    for task_name, pos_set in tasks:
        for factory in factories:
            results.append(
                evaluate_binary_task(
                    task_name=task_name,
                    model_factory=factory,
                    feature_names=feature_names,
                    train_samples=train,
                    val_samples=val,
                    test_samples=test,
                    positive_classes=pos_set,
                )
            )

    class_overhead: Dict[str, Dict[str, float]] = {}
    for cls in sorted({s.label_class for s in samples}):
        cls_test = [s for s in test if s.label_class == cls]
        if cls_test:
            oh_m, oh_sd = _mean_std([s.diagnostics["total_overhead_ratio"] for s in cls_test])
            wire_m = _mean_std([s.diagnostics["total_wire_bytes"] for s in cls_test])[0]
            class_overhead[cls] = {
                "test_sessions": float(len(cls_test)),
                "mean_total_overhead_ratio": round(oh_m, 4),
                "std_total_overhead_ratio": round(oh_sd, 4),
                "mean_outer_wire_bytes": round(wire_m, 1),
            }

    return {
        "schema_version": "directl3-blind-eval-v1",
        "runtime": {
            "python_version": sys.version.split()[0],
            "sklearn_available": HAS_SKLEARN,
            "scipy_available": HAS_SCIPY,
            "model_mode": model_mode,
            "seed": seed,
            "num_features": len(feature_names),
        },
        "dataset_summary": {
            "total_session_groups": len(samples),
            "train_session_groups": len(train),
            "val_session_groups": len(val),
            "test_session_groups": len(test),
            "train_windows": sorted({s.window for s in train}),
            "val_windows": sorted({s.window for s in val}),
            "test_windows": sorted({s.window for s in test}),
            "test_negative_sessions": test_neg_count,
            "zero_fp_clopper_pearson_ucb95": round(zero_fp_ucb95, 6),
            "class_test_overhead": class_overhead,
            "session_group_leakage_check": "PASSED (0 overlapping session_group_id across Train/Val/Test)",
        },
        "warnings": stat_warnings,
        "results": results,
    }


def render_markdown_report(report: Dict[str, Any]) -> str:
    """Format evaluation results as a clear Markdown report."""
    ds = report["dataset_summary"]
    rt = report["runtime"]
    lines: List[str] = [
        "# DirectL3 Independent Blind Traffic Privacy Evaluation Report",
        "",
        "## 1. Split Integrity & Sample-Size Audit",
        f"- **Runtime**: Python `{rt['python_version']}` | scikit-learn=`{rt['sklearn_available']}` | scipy=`{rt['scipy_available']}` | features=`{rt['num_features']}`",
        f"- **3-Way Grouped Split**: Train={ds['train_session_groups']} (`{', '.join(ds['train_windows'])}`), "
        f"Val={ds['val_session_groups']} (`{', '.join(ds['val_windows'])}`), "
        f"Blind-Test={ds['test_session_groups']} (`{', '.join(ds['test_windows'])}`)",
        f"- **Anti-Leakage Assertion**: `{ds['session_group_leakage_check']}`",
        f"- **Negative Blind-Test Sessions (`{NEGATIVE_CLASS}`)**: `N = {ds['test_negative_sessions']}` "
        f"(best-possible 0-FP Clopper-Pearson 95% UCB = `{ds['zero_fp_clopper_pearson_ucb95']:.4%}`)",
        "",
    ]

    if report["warnings"]:
        lines.append("## 2. Statistical & Sample-Size Warnings")
        for w in report["warnings"]:
            lines.append(f"- **WARNING**: {w}")
        lines.append("")

    lines.extend([
        "## 3. Blind-Test Separability & Clopper-Pearson 95% FPR Upper Bounds",
        "",
        "| Task | Model | ROC-AUC | PR-AUC | TPR@5%FPR | Obs FPR / UCB95 (5%) | TPR@1%FPR | Obs FPR / UCB95 (1%) | TPR@0.1%FPR | Obs FPR / UCB95 (0.1%) | Overhead Ratio |",
        "| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ])

    for r in report["results"]:
        ops = {op["target_fpr"]: op for op in r["operating_points"]}
        op5 = ops.get(0.05)
        op1 = ops.get(0.01)
        op01 = ops.get(0.001)

        def _fmt_op(op: Optional[Dict[str, Any]]) -> Tuple[str, str]:
            if op is None:
                return ("-", "-")
            tpr_str = f"{op['test_tpr']:.3f}"
            fpr_str = f"{op['test_fpr']:.3%} / {op['test_fpr_clopper_pearson_ucb95']:.2%}"
            return (tpr_str, fpr_str)

        t5, f5 = _fmt_op(op5)
        t1, f1 = _fmt_op(op1)
        t01, f01 = _fmt_op(op01)
        lines.append(
            f"| `{r['task']}` | `{r['model']}` | {r['test_roc_auc']:.4f} | {r['test_pr_auc']:.4f} "
            f"| {t5} | {f5} | {t1} | {f1} | {t01} | {f01} | {r['mean_total_overhead_ratio']:.2f}x |"
        )

    lines.extend([
        "",
        "## 4. Per-Class Outer-to-Inner Overhead & Top Discriminative Features",
        "",
        "| Class | Test Sessions | Mean Overhead Ratio | Mean Outer Wire Bytes |",
        "| :--- | :---: | :---: | :---: |",
    ])
    for cls, stats in sorted(ds["class_test_overhead"].items()):
        lines.append(
            f"| `{cls}` | {int(stats['test_sessions'])} | {stats['mean_total_overhead_ratio']:.2f}x "
            f"(+/- {stats['std_total_overhead_ratio']:.2f}) | {stats['mean_outer_wire_bytes']:.0f} B |"
        )

    lines.append("")
    lines.append("### Top-3 Features per Task (First Model)")
    seen_tasks: Set[str] = set()
    for r in report["results"]:
        if r["task"] in seen_tasks:
            continue
        seen_tasks.add(r["task"])
        top_str = ", ".join(
            f"`{tf['feature']}` ({tf['importance']:.3f})" for tf in r["top_features"][:3]
        )
        lines.append(f"- `{r['task']}` ({r['model']}): {top_str}")

    return "\n".join(lines)


# ==============================================================================
# 7. End-to-End Synthetic Multi-Window Self-Test (--self-test)
# ==============================================================================

def _make_tls_payload(content_type: int, rec_len: int) -> bytes:
    """Create a synthetic TLS 1.3 record header plus 16-byte snippet."""
    hdr = struct.pack("!BHH", content_type, 0x0303, min(16384, max(1, rec_len)))
    return hdr + b"\x00" * min(16, rec_len)


def _generate_synthetic_session_pcap(
    pcap_path: str,
    label_class: str,
    base_ts: float,
    window_drift_ms: float,
    rng: random.Random,
) -> Tuple[int, str, str]:
    """Generate a realistic synthetic outer-WAN PCAP for one session group.

    Returns (inner_payload_bytes, client_ip, server_ip).
    Uses RFC 5737 TEST-NET documentation addresses exclusively for synthetic tests.
    """
    client_ip = f"192.0.2.{rng.randint(10, 240)}"
    server_ip = f"198.51.100.{rng.randint(10, 240)}"
    server_port = 443

    frames: List[Tuple[float, bytes, int]] = []
    inner_bytes = 0

    def _emit_pkt(
        ts: float,
        uplink: bool,
        cport: int,
        flags: int,
        payload_len: int,
        tls_ctype: Optional[int] = None,
    ) -> None:
        sip, dip = (client_ip, server_ip) if uplink else (server_ip, client_ip)
        sp, dp = (cport, server_port) if uplink else (server_port, cport)
        if payload_len > 0 and tls_ctype is not None:
            snippet = _make_tls_payload(tls_ctype, max(1, payload_len - 5))
        elif payload_len > 0:
            snippet = b"\x00" * min(20, payload_len)
        else:
            snippet = b""
        cap, orig = _build_ipv4_tcp_frame(
            sip, dip, sp, dp, flags, snippet, wire_payload_len=payload_len, linktype=1
        )
        frames.append((ts, cap, orig))

    def _emit_handshake(start_ts: float, cport: int) -> float:
        rtt = max(0.012, rng.gauss(0.035 + window_drift_ms * 1e-3, 0.008))
        _emit_pkt(start_ts, True, cport, 0x02, 0)  # SYN
        _emit_pkt(start_ts + rtt * 0.5, False, cport, 0x12, 0)  # SYN-ACK
        _emit_pkt(start_ts + rtt, True, cport, 0x10, 0)  # ACK
        # TLS 1.3 ClientHello + ServerHello/Certs
        _emit_pkt(start_ts + rtt + 0.002, True, cport, 0x18, rng.randint(480, 620), tls_ctype=22)
        _emit_pkt(start_ts + rtt * 1.6, False, cport, 0x18, rng.randint(1200, 1400), tls_ctype=22)
        _emit_pkt(start_ts + rtt * 1.65, False, cport, 0x18, rng.randint(700, 1200), tls_ctype=22)
        _emit_pkt(start_ts + rtt * 2.1, True, cport, 0x18, rng.randint(70, 120), tls_ctype=22)
        return start_ts + rtt * 2.2

    def _emit_delayed_ack(ts: float, uplink_data: bool, cport: int) -> None:
        # Realistic delayed outer TCP ACK (pure 0-payload ACK every ~2 data segments)
        _emit_pkt(ts + rng.uniform(0.001, 0.004), not uplink_data, cport, 0x10, 0)

    if label_class == "normal_https":
        # Browser-like 2..5 concurrent HTTPS connections carrying ~110-160 KiB inner payload
        n_conns = rng.randint(2, 5)
        ports = [rng.randint(30000, 60000) + i for i in range(n_conns)]
        t = base_ts
        conn_ready = [_emit_handshake(t + i * rng.uniform(0.02, 0.25), p) for i, p in enumerate(ports)]
        n_reqs = rng.randint(12, 20)
        for _ in range(n_reqs):
            idx = rng.randrange(n_conns)
            cport = ports[idx]
            t = max(conn_ready[idx], t + rng.expovariate(2.0))
            req_len = rng.randint(200, 620)
            inner_bytes += max(1, req_len - 22)
            _emit_pkt(t, True, cport, 0x18, req_len, tls_ctype=23)
            resp_t = t + max(0.015, rng.gauss(0.042 + window_drift_ms * 1e-3, 0.012))
            burst_n = rng.randint(5, 11)
            for b in range(burst_n):
                seg = rng.randint(850, 1410) if b < burst_n - 1 else rng.randint(220, 1100)
                inner_bytes += max(1, seg - 22)
                _emit_pkt(resp_t, False, cport, 0x18, seg, tls_ctype=23)
                if b % 2 == 1:
                    _emit_delayed_ack(resp_t, False, cport)
                resp_t += rng.uniform(0.0008, 0.0045)
            conn_ready[idx] = resp_t

    elif label_class == "rfc9484_connect_ip":
        # Single HTTP/2 CONNECT-IP TLS stream carrying matched inner browsing/download bursts
        cport = rng.randint(30000, 60000)
        t = _emit_handshake(base_ts, cport)
        n_exchanges = rng.randint(14, 24)
        for _ in range(n_exchanges):
            t += rng.expovariate(2.6)
            # Inner request + occasional encapsulated inner ACKs
            up_len = rng.choice([88, 120, 280, 460, 560]) + rng.randint(0, 24)
            inner_bytes += max(1, up_len - 36)
            _emit_pkt(t, True, cport, 0x18, up_len, tls_ctype=23)
            dt = t + max(0.014, rng.gauss(0.038 + window_drift_ms * 1e-3, 0.010))
            burst_n = rng.randint(4, 10)
            for b in range(burst_n):
                dn_len = rng.choice([120, 480, 1280, 1380, 1408]) + rng.randint(-20, 16)
                dn_len = max(68, min(1420, dn_len))
                inner_bytes += max(1, dn_len - 36)
                _emit_pkt(dt, False, cport, 0x18, dn_len, tls_ctype=23)
                if b % 2 == 1:
                    _emit_delayed_ack(dt, False, cport)
                dt += rng.uniform(0.001, 0.005)

    elif label_class == "directl3_perf":
        # 5-lane unshaped DirectL3: Lane 0 tiny inner ACKs/SYNs + Lanes 1..4 MTU bulk
        ports = [rng.randint(30000, 60000) + i * 3 for i in range(5)]
        lane_t = [_emit_handshake(base_ts + i * rng.uniform(0.05, 0.35), p) for i, p in enumerate(ports)]
        t = max(lane_t)
        for _ in range(rng.randint(16, 26)):
            t += rng.expovariate(3.0)
            # Lane 0 carries small unpadded inner control/ACK frames
            l0_len = rng.randint(68, 136)
            inner_bytes += max(1, l0_len - 24)
            _emit_pkt(t, True, ports[0], 0x18, l0_len, tls_ctype=23)
            _emit_delayed_ack(t, True, ports[0])
            # Bulk lane carries full 1380B MTU burst
            bulk_port = ports[rng.randint(1, 4)]
            bt = t + rng.uniform(0.012, 0.035)
            burst_n = rng.randint(4, 9)
            for b in range(burst_n):
                blk = rng.choice([1360, 1380, 1396, 1404])
                inner_bytes += max(1, blk - 24)
                _emit_pkt(bt, False, bulk_port, 0x18, blk, tls_ctype=23)
                if b % 2 == 1:
                    _emit_delayed_ack(bt, False, bulk_port)
                bt += rng.uniform(0.0006, 0.0035)

    elif label_class == "directl3_stealth_bucket":
        # Staggered 3..5 lanes with AGGFRAG bucketed blocks {256, 512, 1024, 1360}
        # plus realistic TCP/TLS framing jitter creating partial overlap with normal_https
        n_active = rng.randint(3, 5)
        ports = [rng.randint(30000, 60000) + i * 5 for i in range(n_active)]
        lane_t = [_emit_handshake(base_ts + i * rng.uniform(0.04, 0.30), p) for i, p in enumerate(ports)]
        t = min(lane_t) + 0.15
        buckets = (256, 512, 1024, 1360)
        for _ in range(rng.randint(12, 20)):
            t += rng.expovariate(2.2)
            up_port = ports[rng.randrange(n_active)]
            up_blk = rng.choice((256, 512)) + rng.randint(-28, 38)
            inner_bytes += int(up_blk * rng.uniform(0.68, 0.84))
            _emit_pkt(t, True, up_port, 0x18, max(120, up_blk), tls_ctype=23)
            dt = t + max(0.015, rng.gauss(0.042 + window_drift_ms * 1e-3, 0.013))
            burst_n = rng.randint(5, 10)
            for b in range(burst_n):
                dn_port = ports[rng.randrange(n_active)]
                dn_blk = rng.choice(buckets) + rng.randint(-32, 42)
                dn_blk = max(180, min(1418, dn_blk))
                inner_bytes += int(dn_blk * rng.uniform(0.72, 0.86))
                _emit_pkt(dt, False, dn_port, 0x18, dn_blk, tls_ctype=23)
                if b % 2 == 1:
                    _emit_delayed_ack(dt, False, dn_port)
                dt += rng.uniform(0.001, 0.005)

    elif label_class == "directl3_tfc_cbr":
        # Fixed 1360B blocks with low-variance step-constant CBR pacing + outer TCP ACKs
        ports = [rng.randint(30000, 60000) + i * 7 for i in range(5)]
        lane_t = [_emit_handshake(base_ts + i * rng.uniform(0.15, 0.5), p) for i, p in enumerate(ports)]
        t = max(lane_t)
        pace = rng.uniform(0.040, 0.058)
        for step in range(rng.randint(75, 105)):
            t += max(0.005, rng.gauss(pace, pace * 0.07))
            cport = ports[step % 5]
            blk = 1360 + rng.randint(14, 24)
            uplink = (step % 4 == 0)
            inner_bytes += int(blk * rng.uniform(0.50, 0.64))
            _emit_pkt(t, uplink, cport, 0x18, blk, tls_ctype=23)
            if step % 2 == 1:
                _emit_delayed_ack(t, uplink, cport)

    else:
        raise ValueError(f"Unknown synthetic class {label_class}")

    frames.sort(key=lambda x: x[0])
    write_pcap_file(pcap_path, frames, linktype=1, big_endian=False)
    return (max(1, inner_bytes), client_ip, server_ip)


def _run_unit_assertions(tmp_dir: str) -> List[str]:
    """Run deterministic self-checks on Clopper-Pearson math, PCAP parser, and anti-leakage."""
    checks: List[str] = []

    # 1. Clopper-Pearson exact 0-FP bounds (300 and 2,995 rules)
    ucb_300 = clopper_pearson_upper(0, 300, alpha=0.05)
    ucb_2995 = clopper_pearson_upper(0, 2995, alpha=0.05)
    ucb_2994 = clopper_pearson_upper(0, 2994, alpha=0.05)
    assert ucb_300 < 0.01, f"Expected UCB(0/300) < 0.01, got {ucb_300}"
    assert ucb_2995 < 0.001, f"Expected UCB(0/2995) < 0.001, got {ucb_2995}"
    assert ucb_2994 > 0.001, f"Expected UCB(0/2994) > 0.001, got {ucb_2994}"
    assert min_zero_fp_samples(0.001, 0.05) == 2995

    # 2. Clopper-Pearson k > 0 exact binomial tail verification: P(Bin(n, p_upper) <= k) == 0.05
    for k, n in ((1, 100), (3, 200), (5, 50)):
        p_u = clopper_pearson_upper(k, n, alpha=0.05)
        tail_prob = sum(
            math.comb(n, i) * (p_u ** i) * ((1.0 - p_u) ** (n - i))
            for i in range(0, k + 1)
        )
        assert abs(tail_prob - 0.05) < 1e-8, f"Binomial tail mismatch for ({k},{n}): {tail_prob}"
    checks.append(
        f"Clopper-Pearson exactness PASSED (0/300 -> {ucb_300:.5f}, 0/2995 -> {ucb_2995:.6f}, k>0 binomial tail tol < 1e-8)"
    )

    # 3. PCAP parser check across LE/BE Ethernet, 802.1Q VLAN, and Linux SLL (113)
    for label, lt, be, vlan in (
        ("eth_le", 1, False, None),
        ("eth_be_vlan", 1, True, 100),
        ("linux_sll", 113, False, None),
    ):
        p_file = os.path.join(tmp_dir, f"unit_{label}.pcap")
        cap, orig = _build_ipv4_tcp_frame(
            "192.0.2.1", "198.51.100.1", 40000, 443, 0x18,
            _make_tls_payload(23, 512), wire_payload_len=517, linktype=lt, vlan_id=vlan
        )
        write_pcap_file(p_file, [(1700000000.125, cap, orig)], linktype=lt, big_endian=be)
        parsed = parse_pcap_file(p_file)
        assert len(parsed) == 1, f"{label}: expected 1 pkt, got {len(parsed)}"
        pkt = parsed[0]
        assert pkt.tcp_payload_len == 517, f"{label}: bad tcp_payload_len {pkt.tcp_payload_len}"
        assert pkt.tls_records == ((23, 512),), f"{label}: bad tls_records {pkt.tls_records}"
    checks.append("Pure-Python PCAP parser PASSED (LE/BE Ethernet, 802.1Q VLAN, Linux SLL, TLS record hints)")

    # 4. Multi-lane session_group_id atomic grouping + 1-window refusal + 2-window holdout
    lane_a = os.path.join(tmp_dir, "unit_lane_a.pcap")
    lane_b = os.path.join(tmp_dir, "unit_lane_b.pcap")
    c_a, o_a = _build_ipv4_tcp_frame("192.0.2.2", "198.51.100.2", 41000, 443, 0x18, _make_tls_payload(23, 256), 261)
    c_b, o_b = _build_ipv4_tcp_frame("192.0.2.2", "198.51.100.2", 41001, 443, 0x18, _make_tls_payload(23, 512), 517)
    write_pcap_file(lane_a, [(1700000001.0, c_a, o_a)])
    write_pcap_file(lane_b, [(1700000001.1, c_b, o_b)])
    unit_manifest = os.path.join(tmp_dir, "unit_group_manifest.jsonl")
    with open(unit_manifest, "w", encoding="utf-8") as uf:
        for pf in ("unit_lane_a.pcap", "unit_lane_b.pcap"):
            uf.write(json.dumps({
                "session_group_id": "grp_multi_lane_01",
                "window": "w1",
                "label_class": "directl3_perf",
                "is_tunnel": True,
                "pcap_file": pf,
                "client_ip": "192.0.2.2",
            }) + "\n")
    grouped = load_dataset_from_manifest(unit_manifest)
    assert len(grouped) == 1, f"Expected 1 merged session group, got {len(grouped)}"
    assert grouped[0].features["num_tcp_flows"] == 2.0, "Expected 2 merged TCP lanes in session group"

    # Single-window must raise ValueError unless allow_single_window=True
    raised = False
    try:
        split_three_way_grouped(grouped, allow_single_window=False)
    except ValueError:
        raised = True
    assert raised, "Expected single-window split to be refused by default"

    # Tie-safe threshold calibration check
    thr_tie, val_fpr_tie, _ = calibrate_threshold_on_val([0.5] * 20, target_fpr=0.05)
    assert val_fpr_tie <= 0.05 and thr_tie > 0.5, f"Tie calibration failed: thr={thr_tie}, fpr={val_fpr_tie}"
    checks.append("Session-group merging, single-window refusal & tie-safe Val calibration PASSED")

    return checks


def run_self_test(
    sessions_per_class: int = 24,
    model_mode: str = "auto",
    seed: int = 42,
    keep_dir: bool = False,
) -> Dict[str, Any]:
    """Generate synthetic 3-window multi-class PCAPs and run full evaluation end-to-end."""
    tmp_dir = tempfile.mkdtemp(prefix="directl3_blind_eval_selftest_")
    try:
        unit_checks = _run_unit_assertions(tmp_dir)
        rng = random.Random(seed)
        manifest_path = os.path.join(tmp_dir, "manifest.jsonl")

        windows = (
            ("window_train", 1700000000.0, 0.0),
            ("window_val", 1700014400.0, 4.0),   # +4h, +4ms RTT drift
            ("window_test", 1700028800.0, 8.0),  # +8h, +8ms RTT drift
        )

        with open(manifest_path, "w", encoding="utf-8") as mf:
            for win_name, win_start_ts, drift_ms in windows:
                for cls in KNOWN_CLASSES:
                    for idx in range(1, sessions_per_class + 1):
                        gid = f"selftest__{win_name}__{cls}__s{idx:04d}"
                        rel_pcap = os.path.join("pcaps", win_name, cls, f"{gid}.pcap")
                        abs_pcap = os.path.join(tmp_dir, rel_pcap)
                        base_ts = win_start_ts + idx * 45.0
                        inner_bytes, cip, sip = _generate_synthetic_session_pcap(
                            abs_pcap, cls, base_ts, drift_ms, rng
                        )
                        rec = {
                            "run_id": "selftest",
                            "session_group_id": gid,
                            "window": win_name,
                            "label_class": cls,
                            "is_tunnel": cls != NEGATIVE_CLASS,
                            "pcap_file": rel_pcap,
                            "expected_lanes": 1 if cls in ("normal_https", "rfc9484_connect_ip") else 5,
                            "session_index": idx,
                            "client_ip": cip,
                            "server_ip": sip,
                            "inner_payload_bytes": inner_bytes,
                            "workload_profile": "synthetic_mixed",
                        }
                        mf.write(json.dumps(rec) + "\n")

        samples = load_dataset_from_manifest(manifest_path)
        report = run_full_evaluation(samples, model_mode=model_mode, seed=seed)
        report["self_test_checks"] = unit_checks
        report["self_test_note"] = (
            "Synthetic PCAP data generated solely to verify end-to-end parsing, "
            "feature extraction, 3-way session-grouped splitting, Clopper-Pearson "
            "bounds, and classifier pipeline mechanics (NOT real-world capture data)."
        )
        return report
    finally:
        if keep_dir:
            print(f"[INFO] Retained self-test directory: {tmp_dir}", file=sys.stderr)
        else:
            shutil.rmtree(tmp_dir, ignore_errors=True)


# ==============================================================================
# 8. CLI Entrypoint
# ==============================================================================

def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="DirectL3 v1.0 Independent Blind Traffic Privacy Evaluator"
    )
    parser.add_argument(
        "--manifest",
        help="Path to manifest.jsonl produced by capture_suite.sh",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Generate synthetic 3-window PCAPs and run end-to-end evaluation self-test",
    )
    parser.add_argument(
        "--selftest-sessions",
        type=int,
        default=24,
        help="Sessions per class per window in --self-test mode (default: 24)",
    )
    parser.add_argument(
        "--keep-selftest-dir",
        action="store_true",
        help="Keep temporary synthetic PCAP directory after --self-test",
    )
    parser.add_argument(
        "--models",
        choices=("auto", "pure", "sklearn", "all"),
        default="auto",
        help="Classifier backend: auto (sklearn if available else pure Python), pure, sklearn, all",
    )
    parser.add_argument("--train-windows", nargs="+", default=None, help="Explicit Train window names")
    parser.add_argument("--val-windows", nargs="+", default=None, help="Explicit Val window names")
    parser.add_argument("--test-windows", nargs="+", default=None, help="Explicit Blind-Test window names")
    parser.add_argument(
        "--allow-single-window",
        action="store_true",
        help="Allow exploratory evaluation when only 1 time window exists (emits leakage warning)",
    )
    parser.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed (default: 42)")
    parser.add_argument("--output-md", help="Optional path to write Markdown report")
    parser.add_argument("--output-json", help="Optional path to write JSON report")
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    if not args.self_test and not args.manifest:
        print("Error: specify either --manifest <path> or --self-test.", file=sys.stderr)
        return 2

    if args.self_test:
        report = run_self_test(
            sessions_per_class=args.selftest_sessions,
            model_mode=args.models,
            seed=args.seed,
            keep_dir=args.keep_selftest_dir,
        )
    else:
        samples = load_dataset_from_manifest(args.manifest)
        report = run_full_evaluation(
            samples,
            model_mode=args.models,
            train_windows=args.train_windows,
            val_windows=args.val_windows,
            test_windows=args.test_windows,
            allow_single_window=args.allow_single_window,
            seed=args.seed,
        )

    md_text = render_markdown_report(report)
    json_text = json.dumps(report, indent=2, sort_keys=False)

    if args.output_md:
        with open(args.output_md, "w", encoding="utf-8") as f:
            f.write(md_text + "\n")
    if args.output_json:
        with open(args.output_json, "w", encoding="utf-8") as f:
            f.write(json_text + "\n")

    if args.self_test and "self_test_checks" in report:
        print("## Self-Test Unit Verification")
        for chk in report["self_test_checks"]:
            print(f"- {chk}")
        print("")

    print(md_text)
    print("\n--- JSON SUMMARY REPORT ---")
    print(json_text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
