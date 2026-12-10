#!/usr/bin/env python3
"""Generate synthetic PCAPs and a labelled CSV dataset (offline, seeded, Scapy only).

Nothing is sent on the network: packets are only written to files / kept in memory.

    python scripts/generate_sample_pcap.py --seed 42
"""
from __future__ import annotations

import argparse
import json
import random
import sys
from pathlib import Path

for _cand in (Path(__file__).resolve().parents[1] / "backend", Path("/app")):
    if _cand.exists():
        sys.path.insert(0, str(_cand))

import pandas as pd  # noqa: E402
from scapy.layers.inet import IP, TCP, UDP  # noqa: E402
from scapy.layers.l2 import ARP, Ether  # noqa: E402
from scapy.packet import Raw  # noqa: E402
from scapy.utils import wrpcap  # noqa: E402

from app.ingestion.pcap_parser import FEATURE_NAMES, parse_packets  # noqa: E402

T0 = 1_700_000_000.0
GATEWAY = "192.168.10.1"
DNS = "192.168.10.53"
CLIENTS = [f"192.168.10.{i}" for i in range(100, 110)]
SERVERS = [("192.168.10.10", 80), ("192.168.10.10", 443), ("192.168.10.11", 22), ("192.168.10.12", 8080)]
ATTACKER = "192.168.10.66"
VICTIM = "192.168.10.10"
ATTACKER_MAC = "02:aa:bb:cc:dd:ee"
BCAST = "ff:ff:ff:ff:ff:ff"


def mac_for(ip: str) -> str:
    o = [int(x) for x in ip.split(".")]
    return "02:00:%02x:%02x:%02x:%02x" % tuple(o)


def tcp_pkt(t, src, dst, sport, dport, flags, payload=b""):
    p = Ether(src=mac_for(src), dst=mac_for(dst)) / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags)
    if payload:
        p = p / Raw(load=payload)
    p.time = t
    return p


def udp_pkt(t, src, dst, sport, dport, payload=b""):
    p = Ether(src=mac_for(src), dst=mac_for(dst)) / IP(src=src, dst=dst) / UDP(sport=sport, dport=dport)
    if payload:
        p = p / Raw(load=payload)
    p.time = t
    return p


def arp_pkt(t, op, hwsrc, psrc, hwdst, pdst, eth_dst):
    p = Ether(src=hwsrc, dst=eth_dst) / ARP(op=op, hwsrc=hwsrc, psrc=psrc, hwdst=hwdst, pdst=pdst)
    p.time = t
    return p


def tcp_session(rng: random.Random, t: float, client: str, server: str, sport: int, dport: int):
    dt = lambda: rng.uniform(0.001, 0.05)  # noqa: E731
    pk = [tcp_pkt(t, client, server, sport, dport, "S")]
    t += dt(); pk.append(tcp_pkt(t, server, client, dport, sport, "SA"))
    t += dt(); pk.append(tcp_pkt(t, client, server, sport, dport, "A"))
    for _ in range(rng.randint(2, 6)):
        t += dt(); pk.append(tcp_pkt(t, client, server, sport, dport, "PA", b"x" * rng.randint(40, 400)))
        t += dt(); pk.append(tcp_pkt(t, server, client, dport, sport, "PA", b"y" * rng.randint(100, 1200)))
        t += dt(); pk.append(tcp_pkt(t, client, server, sport, dport, "A"))
    t += dt(); pk.append(tcp_pkt(t, client, server, sport, dport, "FA"))
    t += dt(); pk.append(tcp_pkt(t, server, client, dport, sport, "FA"))
    t += dt(); pk.append(tcp_pkt(t, client, server, sport, dport, "A"))
    return pk


def benign_traffic(rng: random.Random, t0: float, duration: float, sessions: int):
    """Web/SSH/DNS sessions plus consistent ARP exchanges."""
    pk = []
    for _ in range(sessions):
        t = t0 + rng.uniform(0, duration)
        client = rng.choice(CLIENTS)
        sport = rng.randint(20000, 60000)
        if rng.random() < 0.3:
            pk.append(udp_pkt(t, client, DNS, sport, 53, b"q" * rng.randint(30, 60)))
            pk.append(udp_pkt(t + rng.uniform(0.001, 0.03), DNS, client, 53, sport, b"r" * rng.randint(60, 200)))
        else:
            server, port = rng.choice(SERVERS)
            pk += tcp_session(rng, t, client, server, sport, port)
    for client in CLIENTS[:4]:
        t = t0 + rng.uniform(0, duration)
        pk.append(arp_pkt(t, 1, mac_for(client), client, "00:00:00:00:00:00", GATEWAY, BCAST))
        pk.append(arp_pkt(t + 0.001, 2, mac_for(GATEWAY), GATEWAY, mac_for(client), client, mac_for(client)))
    pk.sort(key=lambda p: p.time)
    return pk


def port_scan_traffic(rng, t0, attacker=ATTACKER, victim=VICTIM, tcp_ports=None, udp_ports=None, rate=200.0):
    """TCP SYN probes and UDP probes against one victim (probes only, no replies)."""
    tcp_ports = list(range(1, 1025)) if tcp_ports is None else tcp_ports
    udp_ports = list(range(1, 201)) if udp_ports is None else udp_ports
    pk, t = [], t0
    for port in tcp_ports:
        pk.append(tcp_pkt(t, attacker, victim, rng.randint(30000, 65000), port, "S"))
        t += 1.0 / rate
    for port in udp_ports:
        pk.append(udp_pkt(t, attacker, victim, rng.randint(30000, 65000), port))
        t += 1.0 / rate
    return pk


def syn_flood_traffic(rng, t0, count=3000, rate=1000.0, victim=VICTIM, port=80):
    """Spoofed-source (TEST-NET-3, 203.0.113.0/24) SYNs to one service."""
    return [tcp_pkt(t0 + i / rate, f"203.0.113.{rng.randint(1, 254)}", victim,
                    rng.randint(1024, 65000), port, "S") for i in range(count)]


def udp_flood_traffic(rng, t0, count=4000, rate=1600.0, attacker=ATTACKER, victim=VICTIM,
                      port=5060, sport_pool=40):
    sports = [rng.randint(30000, 65000) for _ in range(sport_pool)]
    return [udp_pkt(t0 + i / rate, attacker, victim, rng.choice(sports), port, b"\x00" * 512)
            for i in range(count)]


def arp_spoof_traffic(rng, t0, victim="192.168.10.100", replies=30):
    """Legit gateway exchange, then unsolicited forged replies claiming the gateway IP."""
    v_mac, gw_mac = mac_for(victim), mac_for(GATEWAY)
    pk = [arp_pkt(t0, 1, v_mac, victim, "00:00:00:00:00:00", GATEWAY, BCAST),
          arp_pkt(t0 + 0.001, 2, gw_mac, GATEWAY, v_mac, victim, v_mac)]
    for i in range(replies):
        pk.append(arp_pkt(t0 + 1 + i + rng.uniform(0, 0.2), 2, ATTACKER_MAC, GATEWAY, v_mac, victim, v_mac))
    return pk


def traffic_spike_traffic(rng, t0, burst_at=10.0, burst_seconds=2.0, pps=1500):
    """Established-looking TCP data burst (no SYN/UDP) from few hosts to a web server."""
    pairs = [(c, rng.randint(40000, 40100)) for c in CLIENTS[:5] for _ in range(2)]
    pk, n = [], int(burst_seconds * pps)
    for i in range(n):
        c, sport = rng.choice(pairs)
        pk.append(tcp_pkt(t0 + burst_at + i / pps, c, VICTIM, sport, 80, "PA", b"z" * rng.randint(100, 900)))
    return pk


def _sorted(pk):
    pk.sort(key=lambda p: p.time)
    return pk


def build_scenarios(seed: int) -> dict[str, tuple[list, list[str]]]:
    """Return {name: (packets, expected_rule_categories)}."""
    rng = random.Random(seed)
    sc = {
        "benign_traffic": (benign_traffic(rng, T0, 60, 120), []),
        "port_scan": (_sorted(benign_traffic(rng, T0, 60, 40) + port_scan_traffic(rng, T0 + 20)), ["Port Scan"]),
        "arp_spoofing": (_sorted(benign_traffic(rng, T0, 60, 40) + arp_spoof_traffic(rng, T0 + 15)),
                         ["ARP Spoofing"]),
        "syn_flood": (_sorted(benign_traffic(rng, T0, 60, 40) + syn_flood_traffic(rng, T0 + 20)), ["SYN Flood"]),
        "udp_flood": (_sorted(benign_traffic(rng, T0, 60, 40) + udp_flood_traffic(rng, T0 + 20)), ["UDP Flood"]),
        "traffic_spike": (_sorted(benign_traffic(rng, T0, 20, 60) + traffic_spike_traffic(rng, T0)),
                          ["Traffic Spike"]),
    }
    return sc


def generate_pcaps(out_dir: Path, seed: int) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest = {}
    for name, (pk, expected) in build_scenarios(seed).items():
        path = out_dir / f"{name}.pcap"
        wrpcap(str(path), pk)
        manifest[path.name] = {"packets": len(pk), "expected_categories": expected}
        print(f"  wrote {path} ({len(pk)} packets)")
    (out_dir / "manifest.json").write_text(json.dumps({"seed": seed, "files": manifest}, indent=2))
    return manifest


def _episode_rows(packets, label: int, attack_type: str) -> list[dict]:
    parsed = parse_packets(packets, max_packets=10_000_000)
    return [{**f["features"], "label": label, "attack_type": attack_type} for f in parsed.flows]


def generate_dataset(csv_path: Path, seed: int, cycles: int = 6) -> pd.DataFrame:
    """Labelled flow CSV built by running the REAL parser, so the schema is identical.

    ARP spoofing and traffic spikes are not flow-level and are rule-only (not in the CSV).
    """
    rng = random.Random(seed)
    episodes: list[list[dict]] = []
    for _ in range(cycles):
        for _ in range(2):
            episodes.append(_episode_rows(benign_traffic(rng, T0, 120, 500), 0, "benign"))
        n_tcp = rng.randint(100, 600)
        ports = rng.sample(range(1, 65536), n_tcp)
        episodes.append(_episode_rows(
            port_scan_traffic(rng, T0, tcp_ports=ports, udp_ports=rng.sample(range(1, 65536), 100)),
            1, "port_scan"))
        episodes.append(_episode_rows(
            syn_flood_traffic(rng, T0, count=rng.randint(800, 2000), port=rng.choice([80, 443, 8080])),
            1, "syn_flood"))
        episodes.append(_episode_rows(
            udp_flood_traffic(rng, T0, count=rng.randint(2000, 4000), sport_pool=200), 1, "udp_flood"))
    rng.shuffle(episodes)  # episode order shuffled; rows inside an episode stay in time order
    df = pd.DataFrame([r for ep in episodes for r in ep])
    df = df[list(FEATURE_NAMES) + ["label", "attack_type"]]
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(csv_path, index=False)
    print(f"  wrote {csv_path} ({len(df)} flows; attacks={int(df['label'].sum())})")
    return df


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    ap = argparse.ArgumentParser(description="Generate synthetic offline PCAPs and a labelled dataset")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--pcap-dir", type=Path, default=root / "data" / "raw_pcaps")
    ap.add_argument("--dataset", type=Path, default=root / "data" / "datasets" / "synthetic_flows.csv")
    ap.add_argument("--cycles", type=int, default=6, help="episode cycles for the CSV dataset")
    ap.add_argument("--skip-dataset", action="store_true")
    args = ap.parse_args()
    print(f"Generating synthetic PCAPs (seed={args.seed})")
    generate_pcaps(args.pcap_dir, args.seed)
    if not args.skip_dataset:
        print("Generating labelled dataset")
        generate_dataset(args.dataset, args.seed, args.cycles)


if __name__ == "__main__":
    main()
