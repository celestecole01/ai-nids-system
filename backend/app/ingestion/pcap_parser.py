"""PCAP parsing and bidirectional flow-feature extraction.

This module owns FEATURE_NAMES, the single feature schema shared by PCAP
extraction, the synthetic dataset, CIC-IDS2017 / UNSW-NB15 mapping, training
and inference.
"""
from __future__ import annotations

import logging
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

import numpy as np
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP
from scapy.utils import PcapReader

logger = logging.getLogger("nids.parser")

# ---- Shared feature schema (order matters; do not change without retraining) ----
FEATURE_NAMES: tuple[str, ...] = (
    "flow_duration",     # seconds between first and last packet
    "fwd_packets",       # packets from the flow initiator
    "bwd_packets",       # packets from the responder
    "total_packets",
    "total_bytes",       # sum of frame lengths
    "avg_packet_size",   # total_bytes / total_packets
    "packet_rate",       # packets per second (0 if duration == 0)
    "byte_rate",         # bytes per second (0 if duration == 0)
    "syn_count",         # TCP packets with SYN set
    "ack_count",         # TCP packets with ACK set
    "rst_count",         # TCP packets with RST set
    "fin_count",         # TCP packets with FIN set
    "udp_packets",
    "tcp_packets",
    "unique_dst_ports",  # distinct dst ports contacted by this flow's source IP in the capture
    "iat_mean",          # inter-arrival time statistics (seconds)
    "iat_std",
    "iat_max",
    "iat_min",
)

FEATURE_DESCRIPTIONS: dict[str, str] = {
    "flow_duration": "Seconds between first and last packet of the flow",
    "fwd_packets": "Packets sent by the flow initiator",
    "bwd_packets": "Packets sent by the responder",
    "total_packets": "Total packets in the flow",
    "total_bytes": "Total frame bytes in the flow",
    "avg_packet_size": "Mean frame size in bytes",
    "packet_rate": "Packets per second (0 when duration is 0)",
    "byte_rate": "Bytes per second (0 when duration is 0)",
    "syn_count": "Packets with TCP SYN flag",
    "ack_count": "Packets with TCP ACK flag",
    "rst_count": "Packets with TCP RST flag",
    "fin_count": "Packets with TCP FIN flag",
    "udp_packets": "UDP packets in the flow",
    "tcp_packets": "TCP packets in the flow",
    "unique_dst_ports": "Distinct destination ports contacted by the source IP in the capture",
    "iat_mean": "Mean inter-arrival time (s)",
    "iat_std": "Std-dev of inter-arrival time (s)",
    "iat_max": "Max inter-arrival time (s)",
    "iat_min": "Min inter-arrival time (s)",
}

_FIN, _SYN, _RST, _ACK = 0x01, 0x02, 0x04, 0x10

SERVICE_PORTS: dict[int, str] = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
    80: "HTTP", 123: "NTP", 443: "HTTPS", 3389: "RDP", 5353: "mDNS", 8080: "HTTP-ALT",
}


class PcapParseError(Exception):
    """Raised when a capture is unreadable, empty or exceeds limits."""


@dataclass
class ArpEvent:
    ts: float
    op: int          # 1 = who-has (request), 2 = is-at (reply)
    hwsrc: str
    psrc: str
    hwdst: str
    pdst: str


@dataclass
class ParsedCapture:
    packet_count: int = 0
    total_bytes: int = 0
    first_ts: float = 0.0
    last_ts: float = 0.0
    flows: list[dict[str, Any]] = field(default_factory=list)
    arp_events: list[ArpEvent] = field(default_factory=list)
    protocol_counts: dict[str, int] = field(default_factory=dict)
    service_counts: dict[str, int] = field(default_factory=dict)
    timeline: list[tuple[int, int, int]] = field(default_factory=list)  # (second, packets, bytes)
    read_ms: float = 0.0      # packet reading + per-packet aggregation
    features_ms: float = 0.0  # flow-feature computation


class _FlowAcc:
    """Mutable per-flow accumulator."""

    __slots__ = ("src_ip", "dst_ip", "src_port", "dst_port", "proto", "start", "end",
                 "fwd", "bwd", "bytes", "syn", "ack", "rst", "fin", "udp", "tcp", "times")

    def __init__(self, src_ip: str, dst_ip: str, src_port: int, dst_port: int, proto: str, ts: float):
        self.src_ip, self.dst_ip, self.src_port, self.dst_port, self.proto = src_ip, dst_ip, src_port, dst_port, proto
        self.start = self.end = ts
        self.fwd = self.bwd = self.bytes = 0
        self.syn = self.ack = self.rst = self.fin = self.udp = self.tcp = 0
        self.times: list[float] = []


def _compute_features(a: _FlowAcc, unique_ports: int) -> dict[str, float]:
    total = a.fwd + a.bwd
    duration = max(a.end - a.start, 0.0)
    if len(a.times) > 1:
        iat = np.diff(np.sort(np.asarray(a.times, dtype=np.float64)))
        iat_mean, iat_std = float(iat.mean()), float(iat.std())
        iat_max, iat_min = float(iat.max()), float(iat.min())
    else:
        iat_mean = iat_std = iat_max = iat_min = 0.0
    return {
        "flow_duration": float(duration),
        "fwd_packets": float(a.fwd),
        "bwd_packets": float(a.bwd),
        "total_packets": float(total),
        "total_bytes": float(a.bytes),
        "avg_packet_size": float(a.bytes / total) if total else 0.0,
        "packet_rate": float(total / duration) if duration > 0 else 0.0,
        "byte_rate": float(a.bytes / duration) if duration > 0 else 0.0,
        "syn_count": float(a.syn),
        "ack_count": float(a.ack),
        "rst_count": float(a.rst),
        "fin_count": float(a.fin),
        "udp_packets": float(a.udp),
        "tcp_packets": float(a.tcp),
        "unique_dst_ports": float(unique_ports),
        "iat_mean": iat_mean,
        "iat_std": iat_std,
        "iat_max": iat_max,
        "iat_min": iat_min,
    }


def parse_packets(packets: Iterable[Any], max_packets: int = 500_000) -> ParsedCapture:
    """Parse an iterable of Scapy packets into flows, ARP events and statistics."""
    t_read = time.perf_counter()
    result = ParsedCapture()
    accs: dict[tuple, _FlowAcc] = {}
    proto_counts: Counter[str] = Counter()
    service_counts: Counter[str] = Counter()
    buckets: dict[int, list[int]] = defaultdict(lambda: [0, 0])

    for pkt in packets:
        result.packet_count += 1
        if result.packet_count > max_packets:
            raise PcapParseError(f"Capture exceeds the maximum of {max_packets} packets")
        ts = float(pkt.time)
        length = len(pkt)
        result.total_bytes += length
        if result.packet_count == 1:
            result.first_ts = ts
        result.last_ts = max(result.last_ts, ts)
        b = buckets[int(ts)]
        b[0] += 1
        b[1] += length

        if pkt.haslayer(ARP):
            arp = pkt[ARP]
            proto_counts["ARP"] += 1
            result.arp_events.append(ArpEvent(ts, int(arp.op), str(arp.hwsrc).lower(), str(arp.psrc),
                                              str(arp.hwdst).lower(), str(arp.pdst)))
            continue

        if pkt.haslayer(IP):
            ip = pkt[IP]
        elif pkt.haslayer(IPv6):
            ip = pkt[IPv6]
        else:
            proto_counts["Other"] += 1
            continue

        src, dst = str(ip.src), str(ip.dst)
        flags = 0
        if pkt.haslayer(TCP):
            l4, proto = pkt[TCP], "TCP"
            sport, dport, flags = int(l4.sport), int(l4.dport), int(l4.flags)
        elif pkt.haslayer(UDP):
            l4, proto = pkt[UDP], "UDP"
            sport, dport = int(l4.sport), int(l4.dport)
        elif pkt.haslayer(ICMP):
            proto, sport, dport = "ICMP", 0, 0
        else:
            proto, sport, dport = "Other", 0, 0
        proto_counts[proto] += 1

        if proto in ("TCP", "UDP"):
            svc = SERVICE_PORTS.get(dport) or SERVICE_PORTS.get(sport)
            if svc:
                service_counts[svc] += 1

        a_end, b_end = (src, sport), (dst, dport)
        lo, hi = (a_end, b_end) if a_end <= b_end else (b_end, a_end)
        key = (proto, lo, hi)
        acc = accs.get(key)
        if acc is None:
            acc = accs[key] = _FlowAcc(src, dst, sport, dport, proto, ts)
        acc.start, acc.end = min(acc.start, ts), max(acc.end, ts)
        acc.times.append(ts)
        acc.bytes += length
        if src == acc.src_ip and sport == acc.src_port:
            acc.fwd += 1
        else:
            acc.bwd += 1
        if proto == "TCP":
            acc.tcp += 1
            acc.syn += 1 if flags & _SYN else 0
            acc.ack += 1 if flags & _ACK else 0
            acc.rst += 1 if flags & _RST else 0
            acc.fin += 1 if flags & _FIN else 0
        elif proto == "UDP":
            acc.udp += 1

    result.read_ms = (time.perf_counter() - t_read) * 1000.0
    if result.packet_count == 0:
        raise PcapParseError("Capture contains no packets")

    t_feat = time.perf_counter()
    ports_by_src: dict[str, set[int]] = defaultdict(set)
    for a in accs.values():
        if a.proto in ("TCP", "UDP"):
            ports_by_src[a.src_ip].add(a.dst_port)
    flows: list[dict[str, Any]] = []
    for fid, a in enumerate(accs.values()):
        flows.append({
            "flow_id": fid,
            "src_ip": a.src_ip, "dst_ip": a.dst_ip,
            "src_port": a.src_port, "dst_port": a.dst_port,
            "protocol": a.proto,
            "start_ts": a.start, "end_ts": a.end,
            "features": _compute_features(a, len(ports_by_src.get(a.src_ip, ()))),
        })
    result.flows = flows
    result.features_ms = (time.perf_counter() - t_feat) * 1000.0
    result.protocol_counts = dict(proto_counts)
    result.service_counts = dict(service_counts)
    result.timeline = sorted((sec, v[0], v[1]) for sec, v in buckets.items())
    return result


def parse_pcap(path: str | Path, max_packets: int = 500_000) -> ParsedCapture:
    """Parse a .pcap / .pcapng file from disk (Scapy detects the format)."""
    reader = None
    try:
        # Explicitly manage the file handle to avoid Windows file-lock issues.
        with Path(path).open("rb") as capture_file:
            try:
                reader = PcapReader(capture_file)
                return parse_packets(reader, max_packets=max_packets)
            finally:
                if reader is not None:
                    try:
                        reader.close()
                    except Exception:  # noqa: BLE001
                        pass

    except PcapParseError:
        raise
    except Exception as exc:  # noqa: BLE001
        logger.warning("PCAP parse failure: %s", exc)
        raise PcapParseError(f"Malformed or unreadable capture: {exc}") from exc


def flows_to_matrix(flows: list[dict[str, Any]]) -> np.ndarray:
    """Return an (N, F) float64 matrix ordered exactly as FEATURE_NAMES."""
    if not flows:
        return np.empty((0, len(FEATURE_NAMES)), dtype=np.float64)
    return np.asarray([[f["features"][n] for n in FEATURE_NAMES] for f in flows], dtype=np.float64)
