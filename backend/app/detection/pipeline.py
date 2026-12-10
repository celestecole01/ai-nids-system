"""Hybrid detection pipeline: parsed capture -> rules + (optional) ML -> explained alerts."""
from __future__ import annotations

import logging
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import numpy as np

from app.detection.dl_model import ModelManager
from app.detection.explainer import (RECOMMENDED_ACTIONS, compose_explanation, heuristic_indicators,
                                     ml_attribution)
from app.detection.rule_engine import RuleEngine, RuleHit, RuleThresholds, escalate
from app.ingestion.pcap_parser import FEATURE_NAMES, ParsedCapture
from app.detection.rule_engine import aggregate_features

logger = logging.getLogger("nids.pipeline")
MAX_ML_ONLY_ALERTS = 25


@dataclass
class PipelineResult:
    alerts: list[dict[str, Any]] = field(default_factory=list)
    flows: list[dict[str, Any]] = field(default_factory=list)
    timeline: list[dict[str, int]] = field(default_factory=list)
    timings: dict[str, float] = field(default_factory=dict)
    ml_available: bool = False
    ml_architecture: str | None = None


def build_timeline(parsed: ParsedCapture, max_points: int = 300) -> list[dict[str, int]]:
    """Per-second buckets, merged into <= max_points bins for charting."""
    if not parsed.timeline:
        return []
    first = parsed.timeline[0][0]
    span = parsed.timeline[-1][0] - first + 1
    step = max(1, -(-span // max_points))  # ceil division
    bins: dict[int, list[int]] = defaultdict(lambda: [0, 0])
    for sec, pk, by in parsed.timeline:
        b = bins[first + ((sec - first) // step) * step]
        b[0] += pk
        b[1] += by
    return [{"t": t, "packets": v[0], "bytes": v[1]} for t, v in sorted(bins.items())]


class DetectionPipeline:
    def __init__(self, manager: ModelManager, thresholds: RuleThresholds, ml_threshold: float = 0.5,
                 ml_alert_threshold: float = 0.8):
        self.manager = manager
        self.engine = RuleEngine(thresholds)
        self.ml_threshold = ml_threshold
        self.ml_alert_threshold = ml_alert_threshold

    # ------------------------------------------------------------------ public
    def run(self, parsed: ParsedCapture) -> PipelineResult:
        t_all = time.perf_counter()
        flows = parsed.flows

        t = time.perf_counter()
        hits = self.engine.evaluate(parsed)
        rule_ms = (time.perf_counter() - t) * 1000

        probs: np.ndarray | None = None
        inputs: np.ndarray | None = None
        ml_ms = 0.0
        if self.manager.available and flows:
            t = time.perf_counter()
            try:
                inputs = self.manager.build_inputs(flows)
                probs = self.manager.predict_proba(inputs)
            except Exception:  # noqa: BLE001 - never let ML break rule-based detection
                logger.exception("ML inference failed; continuing with rules only")
                probs = inputs = None
            ml_ms = (time.perf_counter() - t) * 1000

        for i, f in enumerate(flows):
            if probs is not None:
                p = float(probs[i])
                f["ml_probability"], f["ml_label"] = p, ("Attack" if p >= self.ml_threshold else "Benign")
            else:
                f["ml_probability"], f["ml_label"] = None, None

        t = time.perf_counter()
        alerts, covered = [], set()
        for hit in hits:
            covered.update(hit.flow_ids)
            alerts.append(self._rule_alert(hit, flows, probs, inputs))
        if probs is not None:
            alerts += self._ml_only_alerts(flows, probs, inputs, covered)
        alerts_ms = (time.perf_counter() - t) * 1000

        total_ms = (time.perf_counter() - t_all) * 1000 + parsed.read_ms + parsed.features_ms
        n = max(len(flows), 1)
        timings = {
            "parse_read_ms": round(parsed.read_ms, 3), "flow_extraction_ms": round(parsed.features_ms, 3),
            "rule_engine_ms": round(rule_ms, 3), "ml_inference_ms": round(ml_ms, 3),
            "alert_build_ms": round(alerts_ms, 3), "total_ms": round(total_ms, 3),
            "flows": len(flows), "per_flow_total_ms": round(total_ms / n, 4),
            "per_flow_rule_ms": round(rule_ms / n, 5), "per_flow_ml_ms": round(ml_ms / n, 5),
        }
        arch = self.manager.bundle.cfg["arch"] if self.manager.bundle else None
        return PipelineResult(alerts, flows, build_timeline(parsed), timings, probs is not None, arch)

    # ----------------------------------------------------------------- helpers
    def _rule_alert(self, hit: RuleHit, flows: list[dict[str, Any]], probs, inputs) -> dict[str, Any]:
        dl, conf, ml_expl, escalated = "Unavailable", None, None, False
        if probs is not None:
            if hit.flow_ids:
                ids = np.asarray(hit.flow_ids)
                k = int(ids[int(np.argmax(probs[ids]))])
                p = float(probs[k])
                attack = p >= self.ml_threshold
                dl, conf, escalated = ("Attack" if attack else "Benign"), (p if attack else 1.0 - p), attack
                ml_expl = ml_attribution(self.manager.predict_proba, inputs[k], FEATURE_NAMES, flows[k]["features"])
                ml_expl["flow_id"] = k
                ml_expl["basis"] = "highest-probability flow among those matched by the rule"
            else:
                dl = "Not applicable"
        indicators = heuristic_indicators(hit.features)
        severity = escalate(hit.severity) if escalated else hit.severity
        features = dict(hit.features)
        features["heuristic_indicators"] = indicators
        return {
            "category": hit.category, "severity": severity, "src_ip": hit.src_ip, "dst_ip": hit.dst_ip,
            "detected_at": datetime.now(timezone.utc), "rules": hit.rules, "features": features,
            "dl_prediction": dl, "confidence": conf,
            "explanation": compose_explanation(hit.category, hit.detail, hit.rules, dl, conf, ml_expl,
                                               indicators, escalated),
            "ml_explanation": ml_expl,
            "recommended_action": RECOMMENDED_ACTIONS.get(hit.category, RECOMMENDED_ACTIONS["ML Anomaly"]),
            "flow_count": len(hit.flow_ids),
        }

    def _ml_only_alerts(self, flows, probs, inputs, covered: set[int]) -> list[dict[str, Any]]:
        by_src: dict[str, list[int]] = defaultdict(list)
        for i, f in enumerate(flows):
            if i not in covered and probs[i] >= self.ml_alert_threshold:
                by_src[f["src_ip"]].append(i)
        ranked = sorted(by_src.items(), key=lambda kv: -max(probs[i] for i in kv[1]))[:MAX_ML_ONLY_ALERTS]
        out = []
        for src, ids in ranked:
            k = max(ids, key=lambda i: probs[i])
            p = float(probs[k])
            sel = [flows[i] for i in ids]
            dsts = Counter(f["dst_ip"] for f in sel)
            rules = [{"rule": "ml_alert_threshold", "description": "Deep-learning attack probability (max over flows)",
                      "operator": ">=", "threshold": self.ml_alert_threshold, "observed": round(p, 4)}]
            ml_expl = ml_attribution(self.manager.predict_proba, inputs[k], FEATURE_NAMES, flows[k]["features"])
            ml_expl["flow_id"] = k
            ml_expl["basis"] = "highest-probability flow from this source"
            features = aggregate_features(sel)
            indicators = heuristic_indicators(features)
            features["heuristic_indicators"] = indicators
            detail = (f"No deterministic rule fired, but the model classified {len(ids)} flow(s) from {src} "
                      f"as attack-like.")
            out.append({
                "category": "ML Anomaly", "severity": "High" if p >= 0.95 else "Medium",
                "src_ip": src, "dst_ip": next(iter(dsts)) if len(dsts) == 1 else None,
                "detected_at": datetime.now(timezone.utc), "rules": rules, "features": features,
                "dl_prediction": "Attack", "confidence": p,
                "explanation": compose_explanation("ML Anomaly", detail, rules, "Attack", p, ml_expl, indicators, False),
                "ml_explanation": ml_expl, "recommended_action": RECOMMENDED_ACTIONS["ML Anomaly"],
                "flow_count": len(ids),
            })
        return out
