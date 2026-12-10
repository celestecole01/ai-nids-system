"""Unit tests: rule engine, flow extraction."""
from __future__ import annotations

import random

import pytest

import generate_sample_pcap as gen
from app.detection.rule_engine import RuleEngine, RuleThresholds
from app.ingestion.pcap_parser import FEATURE_NAMES, flows_to_matrix, parse_packets, parse_pcap

ENGINE = RuleEngine(RuleThresholds())


def categories(pcap_files, name):
    parsed = parse_pcap(pcap_files[name][0])
    return parsed, ENGINE.evaluate(parsed)


def test_benign_traffic_raises_no_rule_alerts(pcap_files):
    _, hits = categories(pcap_files, "benign_traffic")
    assert hits == [], [(h.category, h.rules) for h in hits]


def test_port_scan_detected_with_thresholds(pcap_files):
    _, hits = categories(pcap_files, "port_scan")
    scan = [h for h in hits if h.category == "Port Scan"]
    assert scan, "port scan not detected"
    assert scan[0].src_ip == gen.ATTACKER and scan[0].dst_ip == gen.VICTIM
    r = scan[0].rules[0]
    assert r["threshold"] == 20 and r["observed"] >= 20
    assert {h.rules[0]["description"].split()[1] for h in scan} >= {"TCP"}


def test_arp_spoofing_detected(pcap_files):
    _, hits = categories(pcap_files, "arp_spoofing")
    cats = {h.category: h for h in hits}
    assert cats["ARP Spoofing"].severity == "Critical"
    assert cats["ARP Spoofing"].src_ip == gen.GATEWAY
    assert cats["Duplicate ARP Replies"].rules[0]["observed"] >= 5


def test_syn_flood_detected(pcap_files):
    _, hits = categories(pcap_files, "syn_flood")
    flood = [h for h in hits if h.category == "SYN Flood"]
    assert flood and flood[0].dst_ip == gen.VICTIM
    assert flood[0].rules[0]["observed"] >= 100


def test_udp_flood_detected(pcap_files):
    _, hits = categories(pcap_files, "udp_flood")
    flood = [h for h in hits if h.category == "UDP Flood"]
    assert flood and flood[0].src_ip == gen.ATTACKER
    assert any(r["rule"] == "udp_flood_min_pps" and r["observed"] >= 200 for r in flood[0].rules)


def test_traffic_spike_detected(pcap_files):
    _, hits = categories(pcap_files, "traffic_spike")
    spike = [h for h in hits if h.category == "Traffic Spike"]
    assert spike and spike[0].rules[0]["observed"] >= 800


def test_thresholds_are_configurable(pcap_files):
    parsed = parse_pcap(pcap_files["port_scan"][0])
    strict = RuleEngine(RuleThresholds(port_scan_min_targets=100_000))
    assert not [h for h in strict.evaluate(parsed) if h.category == "Port Scan"]


def test_flow_extraction_features():
    rng = random.Random(1)
    pk = gen.tcp_session(rng, gen.T0, "10.0.0.1", "10.0.0.2", 40000, 80)
    parsed = parse_packets(pk)
    assert len(parsed.flows) == 1
    f = parsed.flows[0]
    assert set(f["features"]) == set(FEATURE_NAMES)
    ft = f["features"]
    assert ft["syn_count"] == 2 and ft["fin_count"] == 2 and ft["rst_count"] == 0   # SYN + SYN/ACK
    assert ft["fwd_packets"] + ft["bwd_packets"] == ft["total_packets"] == len(pk)
    assert ft["tcp_packets"] == len(pk) and ft["udp_packets"] == 0
    assert ft["flow_duration"] > 0 and ft["iat_min"] <= ft["iat_mean"] <= ft["iat_max"]
    assert parsed.protocol_counts == {"TCP": len(pk)}
    assert flows_to_matrix(parsed.flows).shape == (1, len(FEATURE_NAMES))


def test_flow_is_bidirectional_and_service_identified():
    pk = [gen.udp_pkt(1.0, "10.0.0.1", "10.0.0.53", 5000, 53, b"q"),
          gen.udp_pkt(1.1, "10.0.0.53", "10.0.0.1", 53, 5000, b"r")]
    parsed = parse_packets(pk)
    assert len(parsed.flows) == 1
    assert parsed.flows[0]["features"]["fwd_packets"] == 1 and parsed.flows[0]["features"]["bwd_packets"] == 1
    assert parsed.service_counts.get("DNS") == 2


def test_dataset_schema_matches_feature_schema(tmp_path):
    df = gen.generate_dataset(tmp_path / "d.csv", seed=3, cycles=1)
    assert list(df.columns) == list(FEATURE_NAMES) + ["label", "attack_type"]
    assert set(df["label"].unique()) == {0, 1}
