"""Deterministic Layer-1 detection: scans, ARP attacks, floods, spikes.

Every hit carries the rule name, threshold and observed value so the explainer
can quote real numbers rather than generic text.
"""
from __future__ import annotations

import logging
from collections import Counter, defaultdict
from dataclasses import dataclass, field, fields
from typing import Any

import numpy as np

from app.ingestion.pcap_parser import ParsedCapture

logger = logging.getLogger("nids.rules")

SEVERITY_ORDER = ["Low", "Medium", "High", "Critical"]


def escalate(severity: str) -> str:
    """Raise severity by one level (capped at Critical)."""
    return SEVERITY_ORDER[min(SEVERITY_ORDER.index(severity) + 1, len(SEVERITY_ORDER) - 1)]


@dataclass(frozen=True)
class RuleThresholds:
    port_scan_min_targets: int = 20
    port_scan_max_probe_packets: int = 4
    syn_flood_min_halfopen: int = 100
    udp_flood_min_packets: int = 500
    udp_flood_min_pps: float = 200.0
    udp_flood_max_ports: int = 10
    spike_min_packets: int = 800
    spike_factor: float = 5.0
    spike_min_seconds: int = 5
    arp_unsolicited_min: int = 5
    rst_min_flows: int = 30
    rst_min_ratio: float = 0.5

    @classmethod
    def from_settings(cls, s: Any) -> "RuleThresholds":
        return cls(**{f.name: getattr(s, f.name) for f in fields(cls)})


@dataclass
class RuleHit:
    category: str
    severity: str
    src_ip: str | None
    dst_ip: str | None
    event_ts: float
    rules: list[dict[str, Any]]
    flow_ids: list[int] = field(default_factory=list)
    features: dict[str, Any] = field(default_factory=dict)
    detail: str = ""


def _rule(name: str, description: str, threshold: Any, observed: Any, operator: str = ">=") -> dict[str, Any]:
    return {"rule": name, "description": description, "operator": operator,
            "threshold": threshold, "observed": observed}


def aggregate_features(flows: list[dict[str, Any]]) -> dict[str, Any]:
    """Combine flow features of a hit into one schema-shaped summary."""
    if not flows:
        return {}
    fs = [f["features"] for f in flows]
    s = lambda k: float(sum(x[k] for x in fs))  # noqa: E731
    start, end = min(f["start_ts"] for f in flows), max(f["end_ts"] for f in flows)
    dur = max(end - start, 0.0)
    pk, by = s("total_packets"), s("total_bytes")
    return {
        "flow_count": len(flows), "flow_duration": dur,
        "fwd_packets": s("fwd_packets"), "bwd_packets": s("bwd_packets"),
        "total_packets": pk, "total_bytes": by,
        "avg_packet_size": by / pk if pk else 0.0,
        "packet_rate": pk / dur if dur > 0 else 0.0,
        "byte_rate": by / dur if dur > 0 else 0.0,
        "syn_count": s("syn_count"), "ack_count": s("ack_count"),
        "rst_count": s("rst_count"), "fin_count": s("fin_count"),
        "udp_packets": s("udp_packets"), "tcp_packets": s("tcp_packets"),
        "unique_dst_ports": float(len({f["dst_port"] for f in flows})),
        "iat_mean": float(np.mean([x["iat_mean"] for x in fs])),
        "iat_std": float(np.mean([x["iat_std"] for x in fs])),
        "iat_max": float(max(x["iat_max"] for x in fs)),
        "iat_min": float(min(x["iat_min"] for x in fs)),
    }


class RuleEngine:
    def __init__(self, thresholds: RuleThresholds | None = None):
        self.th = thresholds or RuleThresholds()

    def evaluate(self, parsed: ParsedCapture) -> list[RuleHit]:
        hits: list[RuleHit] = []
        hits += self._port_scan(parsed.flows)
        hits += self._syn_flood(parsed.flows)
        hits += self._udp_flood(parsed.flows)
        hits += self._arp(parsed)
        hits += self._spike(parsed)
        hits += self._rst_pattern(parsed.flows)
        hits.sort(key=lambda h: h.event_ts)
        return hits

    # -- TCP/UDP port scanning: many distinct probe-like targets from one source --
    def _port_scan(self, flows: list[dict[str, Any]]) -> list[RuleHit]:
        th = self.th
        targets: dict[tuple[str, str], dict[tuple[str, int], list[int]]] = defaultdict(dict)
        for f in flows:
            if f["protocol"] not in ("TCP", "UDP"):
                continue
            if f["features"]["total_packets"] > th.port_scan_max_probe_packets:
                continue
            targets[(f["src_ip"], f["protocol"])].setdefault((f["dst_ip"], f["dst_port"]), []).append(f["flow_id"])
        out: list[RuleHit] = []
        for (src, proto), tmap in targets.items():
            n = len(tmap)
            if n < th.port_scan_min_targets:
                continue
            ids = [i for lst in tmap.values() for i in lst]
            sel = [flows[i] for i in ids]
            dsts = Counter(d for d, _ in tmap)
            dst = next(iter(dsts)) if len(dsts) == 1 else None
            sev = "High" if n >= 10 * th.port_scan_min_targets else "Medium"
            out.append(RuleHit(
                category="Port Scan", severity=sev, src_ip=src, dst_ip=dst,
                event_ts=min(f["start_ts"] for f in sel),
                rules=[_rule("port_scan_min_targets",
                             f"Distinct {proto} (dst IP, dst port) targets probed with <= "
                             f"{th.port_scan_max_probe_packets} packets each",
                             th.port_scan_min_targets, n)],
                flow_ids=ids, features=aggregate_features(sel),
                detail=f"{src} probed {n} distinct {proto} targets across {len(dsts)} host(s) with "
                       f"short, probe-like flows."))
        return out

    # -- SYN flood: many half-open connections to the same service --
    def _syn_flood(self, flows: list[dict[str, Any]]) -> list[RuleHit]:
        th = self.th
        groups: dict[tuple[str, int], list[int]] = defaultdict(list)
        for f in flows:
            ft = f["features"]
            if f["protocol"] == "TCP" and ft["syn_count"] >= 1 and ft["ack_count"] == 0 and ft["bwd_packets"] == 0:
                groups[(f["dst_ip"], f["dst_port"])].append(f["flow_id"])
        out: list[RuleHit] = []
        for (dst, port), ids in groups.items():
            n = len(ids)
            if n < th.syn_flood_min_halfopen:
                continue
            sel = [flows[i] for i in ids]
            srcs = Counter(f["src_ip"] for f in sel)
            span = max(f["end_ts"] for f in sel) - min(f["start_ts"] for f in sel)
            rate = n / span if span > 0 else float(n)
            sev = "Critical" if n >= 10 * th.syn_flood_min_halfopen else "High"
            out.append(RuleHit(
                category="SYN Flood", severity=sev,
                src_ip=next(iter(srcs)) if len(srcs) == 1 else None, dst_ip=dst,
                event_ts=min(f["start_ts"] for f in sel),
                rules=[_rule("syn_flood_min_halfopen", "Half-open TCP flows (SYN, no ACK, no reply) to one dst IP:port",
                             th.syn_flood_min_halfopen, n),
                       _rule("syn_rate_observed", "Approximate SYN rate (informational)", None, round(rate, 1), "info"),
                       _rule("distinct_sources", "Distinct source IPs (informational)", None, len(srcs), "info")],
                flow_ids=ids, features=aggregate_features(sel),
                detail=f"{n} half-open TCP connections targeted {dst}:{port} from {len(srcs)} source IP(s) "
                       f"at ~{rate:.0f} SYN/s."))
        return out

    # -- UDP flood: high packet volume and rate to one host on few ports --
    def _udp_flood(self, flows: list[dict[str, Any]]) -> list[RuleHit]:
        th = self.th
        groups: dict[str, list[int]] = defaultdict(list)
        for f in flows:
            if f["protocol"] == "UDP":
                groups[f["dst_ip"]].append(f["flow_id"])
        out: list[RuleHit] = []
        for dst, ids in groups.items():
            sel = [flows[i] for i in ids]
            pkts = int(sum(f["features"]["total_packets"] for f in sel))
            ports = {f["dst_port"] for f in sel}
            dur = max(f["end_ts"] for f in sel) - min(f["start_ts"] for f in sel)
            pps = pkts / dur if dur > 0 else float(pkts)
            if pkts < th.udp_flood_min_packets or pps < th.udp_flood_min_pps or len(ports) > th.udp_flood_max_ports:
                continue
            weights = Counter()
            for f in sel:
                weights[f["src_ip"]] += int(f["features"]["total_packets"])
            sev = "Critical" if pps >= 5 * th.udp_flood_min_pps else "High"
            out.append(RuleHit(
                category="UDP Flood", severity=sev,
                src_ip=next(iter(weights)) if len(weights) == 1 else weights.most_common(1)[0][0], dst_ip=dst,
                event_ts=min(f["start_ts"] for f in sel),
                rules=[_rule("udp_flood_min_packets", "UDP packets to one destination host", th.udp_flood_min_packets, pkts),
                       _rule("udp_flood_min_pps", "UDP packets per second", th.udp_flood_min_pps, round(pps, 1)),
                       _rule("udp_flood_max_ports", "Distinct destination ports (low = flood, high = scan)",
                             th.udp_flood_max_ports, len(ports), "<=")],
                flow_ids=ids, features=aggregate_features(sel),
                detail=f"{pkts} UDP packets reached {dst} at ~{pps:.0f} pkt/s on {len(ports)} port(s) "
                       f"from {len(weights)} source(s)."))
        return out

    # -- ARP: IP-to-MAC conflicts and unsolicited (duplicate) replies --
    def _arp(self, parsed: ParsedCapture) -> list[RuleHit]:
        th = self.th
        events = sorted(parsed.arp_events, key=lambda e: e.ts)
        if not events:
            return []
        ip_macs: dict[str, Counter] = defaultdict(Counter)
        pending: Counter = Counter()           # (requester_ip, target_ip) outstanding requests
        unsolicited: dict[tuple[str, str], list[float]] = defaultdict(list)
        for e in events:
            if e.psrc and e.psrc != "0.0.0.0":
                ip_macs[e.psrc][e.hwsrc] += 1
            if e.op == 1:
                pending[(e.psrc, e.pdst)] += 1
            elif e.op == 2:
                key = (e.pdst, e.psrc)
                if pending[key] > 0:
                    pending[key] -= 1
                else:
                    unsolicited[(e.hwsrc, e.psrc)].append(e.ts)
        out: list[RuleHit] = []
        for ip, macs in ip_macs.items():
            if len(macs) > 1:
                first = min(e.ts for e in events if e.psrc == ip)
                out.append(RuleHit(
                    category="ARP Spoofing", severity="Critical", src_ip=ip, dst_ip=None, event_ts=first,
                    rules=[_rule("arp_ip_mac_conflict", "Distinct MAC addresses claiming the same IP", 2, len(macs)),
                           _rule("arp_macs_seen", "MACs and packet counts (informational)", None, dict(macs), "info")],
                    features={"arp_events": sum(macs.values()), "distinct_macs": len(macs)},
                    detail=f"IP {ip} was announced by {len(macs)} different MAC addresses "
                           f"({', '.join(macs)}), which is consistent with ARP cache poisoning "
                           f"(it can also be a legitimate failover or NIC change)."))
        for (mac, ip), times in unsolicited.items():
            if len(times) >= th.arp_unsolicited_min:
                out.append(RuleHit(
                    category="Duplicate ARP Replies", severity="High", src_ip=ip, dst_ip=None, event_ts=min(times),
                    rules=[_rule("arp_unsolicited_min", "ARP replies with no matching request", th.arp_unsolicited_min, len(times))],
                    features={"arp_events": len(times), "sender_mac": mac},
                    detail=f"MAC {mac} sent {len(times)} unsolicited ARP replies claiming {ip}."))
        return out

    # -- Sudden packet-rate spike relative to the capture's own baseline --
    def _spike(self, parsed: ParsedCapture) -> list[RuleHit]:
        th = self.th
        if not parsed.timeline:
            return []
        buckets = {s: (p, b) for s, p, b in parsed.timeline}
        first, last = min(buckets), max(buckets)
        n = last - first + 1
        if n < th.spike_min_seconds:
            return []
        counts = [buckets.get(first + i, (0, 0))[0] for i in range(n)]
        baseline = float(np.median(counts))
        limit = max(th.spike_min_packets, th.spike_factor * max(baseline, 1.0))
        secs = [first + i for i, c in enumerate(counts) if c >= limit]
        groups: list[list[int]] = []
        for s in secs:
            if groups and s - groups[-1][-1] == 1:
                groups[-1].append(s)
            else:
                groups.append([s])
        out: list[RuleHit] = []
        for g in groups:
            peak = max(buckets[s][0] for s in g)
            total_p, total_b = sum(buckets[s][0] for s in g), sum(buckets[s][1] for s in g)
            sev = "High" if peak >= 4 * th.spike_min_packets else "Medium"
            out.append(RuleHit(
                category="Traffic Spike", severity=sev, src_ip=None, dst_ip=None, event_ts=float(g[0]),
                rules=[_rule("spike_min_packets", "Packets in the busiest second", th.spike_min_packets, peak),
                       _rule("spike_factor", "Multiple of the median per-second packet count",
                             th.spike_factor, round(peak / max(baseline, 1.0), 1)),
                       _rule("baseline_pps", "Median packets per second (informational)", None, baseline, "info")],
                features={"total_packets": float(total_p), "total_bytes": float(total_b),
                          "packet_rate": float(peak), "flow_duration": float(len(g)), "flow_count": 0},
                detail=f"Traffic peaked at {peak} pkt/s for {len(g)} s versus a median of {baseline:.0f} pkt/s."))
        return out

    # -- Suspicious pattern: many RST-bearing TCP flows from one source --
    def _rst_pattern(self, flows: list[dict[str, Any]]) -> list[RuleHit]:
        th = self.th
        per_src: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for f in flows:
            if f["protocol"] == "TCP":
                per_src[f["src_ip"]].append(f)
        out: list[RuleHit] = []
        for src, fl in per_src.items():
            rst = [f for f in fl if f["features"]["rst_count"] > 0]
            ratio = len(rst) / len(fl)
            if len(rst) >= th.rst_min_flows and ratio >= th.rst_min_ratio:
                out.append(RuleHit(
                    category="Suspicious Traffic Pattern", severity="Low", src_ip=src, dst_ip=None,
                    event_ts=min(f["start_ts"] for f in rst),
                    rules=[_rule("rst_min_flows", "TCP flows containing RST", th.rst_min_flows, len(rst)),
                           _rule("rst_min_ratio", "Share of the source's TCP flows with RST", th.rst_min_ratio, round(ratio, 2))],
                    flow_ids=[f["flow_id"] for f in rst], features=aggregate_features(rst),
                    detail=f"{len(rst)} of {len(fl)} TCP flows involving {src} were reset, which is typical of "
                           f"connections to closed ports or aborted sessions."))
        return out
