#!/usr/bin/env python3
"""Measure PCAP processing, flow extraction, rule engine, ML inference and per-flow latency.

    python scripts/benchmark_latency.py --repeats 5
Works without a trained model (ML columns are then reported as unavailable).
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for cand in (ROOT / "backend", Path("/app"), Path(__file__).resolve().parent):
    if cand.exists():
        sys.path.insert(0, str(cand))

import pandas as pd  # noqa: E402
from scapy.utils import wrpcap  # noqa: E402

import generate_sample_pcap as gen  # noqa: E402
from app.config import get_settings  # noqa: E402
from app.detection.dl_model import ModelManager  # noqa: E402
from app.detection.pipeline import DetectionPipeline  # noqa: E402
from app.detection.rule_engine import RuleThresholds  # noqa: E402
from app.ingestion.pcap_parser import parse_pcap  # noqa: E402

KEYS = ["parse_read_ms", "flow_extraction_ms", "rule_engine_ms", "ml_inference_ms", "total_ms",
        "per_flow_total_ms", "per_flow_rule_ms", "per_flow_ml_ms"]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repeats", type=int, default=5)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--out", type=Path, default=ROOT / "data" / "benchmark_latency")
    a = ap.parse_args()

    s = get_settings()
    manager = ModelManager(s.model_dir, s.active_model, s.ml_device, s.ml_threshold)
    manager.load()
    pipeline = DetectionPipeline(manager, RuleThresholds.from_settings(s), s.ml_threshold, s.ml_alert_threshold)
    print(f"ML available: {manager.available}" + ("" if manager.available else f" ({manager.reason})"))

    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        for name, (packets, _) in gen.build_scenarios(a.seed).items():
            path = Path(tmp) / f"{name}.pcap"
            wrpcap(str(path), packets)
            runs = []
            for _ in range(a.repeats):
                t = time.perf_counter()
                parsed = parse_pcap(path, s.max_packets)
                res = pipeline.run(parsed)
                wall = (time.perf_counter() - t) * 1000
                runs.append({**res.timings, "wall_ms": wall})
            row = {"scenario": name, "packets": parsed.packet_count, "flows": len(parsed.flows),
                   "alerts": len(res.alerts), "ml_available": res.ml_available}
            for k in KEYS + ["wall_ms"]:
                row[k] = round(statistics.mean(r[k] for r in runs), 4)
            rows.append(row)
            print(f"{name:15s} pkts={row['packets']:6d} flows={row['flows']:5d} wall={row['wall_ms']:9.1f} ms "
                  f"per-flow={row['per_flow_total_ms']:.4f} ms ml={row['ml_inference_ms']:.2f} ms")

    a.out.parent.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(rows).to_csv(a.out.with_suffix(".csv"), index=False)
    a.out.with_suffix(".json").write_text(json.dumps({"repeats": a.repeats, "results": rows}, indent=2))
    print(f"Saved {a.out.with_suffix('.csv')} and .json")


if __name__ == "__main__":
    main()
