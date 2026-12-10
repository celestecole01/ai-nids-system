"""End-to-end detection, explainability, ML inference and performance tests."""
from __future__ import annotations

import time

import numpy as np
import pytest

from app.detection.explainer import compose_explanation, heuristic_indicators, ml_attribution
from app.detection.pipeline import DetectionPipeline
from app.detection.rule_engine import RuleThresholds
from app.ingestion.pcap_parser import FEATURE_NAMES, parse_pcap

SCENARIOS = ["port_scan", "arp_spoofing", "syn_flood", "udp_flood", "traffic_spike"]


# ----------------------------------------------------------------- end to end
@pytest.mark.parametrize("name", SCENARIOS)
def test_e2e_upload_generates_and_persists_expected_alerts(client, pcap_files, name):
    path, expected = pcap_files[name]
    r = client.post("/api/analyze/pcap", files={"file": (path.name, path.read_bytes(), "x")})
    assert r.status_code == 201
    job = r.json()
    persisted = client.get("/api/alerts", params={"job_id": job["id"], "page_size": 200}).json()
    cats = {a["category"] for a in persisted["items"]}
    assert set(expected) <= cats, f"{name}: expected {expected}, got {cats}"
    assert persisted["total"] == job["alert_count"]
    for a in persisted["items"]:
        assert a["severity"] in {"Low", "Medium", "High", "Critical"}
        assert a["explanation"] and a["recommended_action"] and a["rules"]


def test_e2e_benign_pcap_has_no_alerts(client, pcap_files):
    path, _ = pcap_files["benign_traffic"]
    job = client.post("/api/analyze/pcap", files={"file": (path.name, path.read_bytes(), "x")}).json()
    assert job["alert_count"] == 0 and job["flow_count"] > 0


def test_same_seed_generates_identical_traffic():
    import generate_sample_pcap as gen
    a = gen.build_scenarios(5)["syn_flood"][0]
    b = gen.build_scenarios(5)["syn_flood"][0]
    assert [bytes(p) for p in a[:200]] == [bytes(p) for p in b[:200]]


# ----------------------------------------------------------------- explainability
def test_rule_explanation_quotes_thresholds_and_observed(pcap_files):
    parsed = parse_pcap(pcap_files["syn_flood"][0])
    pipe = DetectionPipeline(_NoModel(), RuleThresholds())
    alert = next(a for a in pipe.run(parsed).alerts if a["category"] == "SYN Flood")
    assert "observed" in alert["explanation"] and "100" in alert["explanation"]
    assert "unavailable" in alert["explanation"].lower()
    assert alert["features"]["heuristic_indicators"]


def test_heuristic_indicators_are_labelled_in_text():
    text = compose_explanation("X", "d", [], "Unavailable", None, None, ["very high packet rate"], False)
    assert "Heuristic indicators (not model-derived)" in text
    assert heuristic_indicators({"syn_count": 5, "ack_count": 0})


def test_occlusion_attribution_identifies_the_driving_feature():
    names = FEATURE_NAMES
    j = names.index("syn_count")
    predict = lambda x: 1 / (1 + np.exp(-3 * np.asarray(x)[..., j].reshape(len(x), -1).mean(axis=1)))  # noqa: E731
    x = np.zeros(len(names), dtype=np.float32)
    x[j] = 2.0
    out = ml_attribution(predict, x, names, {"syn_count": 9.0}, top_k=3)
    assert out["method"] == "occlusion_mean_baseline"
    assert out["top_features"][0]["feature"] == "syn_count" and out["top_features"][0]["contribution"] > 0
    assert "not proof" in out["interpretation"]


# ----------------------------------------------------------------- ML inference
@pytest.mark.parametrize("arch", ["mlp", "lstm"])
def test_ml_prediction_shapes_and_ranges(trained_models, pcap_files, arch):
    mgr = trained_models[arch]
    parsed = parse_pcap(pcap_files["syn_flood"][0])
    inputs = mgr.build_inputs(parsed.flows)
    probs = mgr.predict_proba(inputs)
    assert probs.shape == (len(parsed.flows),)
    assert ((probs >= 0) & (probs <= 1)).all()
    assert mgr.status()["available"] and mgr.status()["architecture"] == arch


def test_ml_scores_attack_traffic_higher_than_benign(trained_models, pcap_files):
    mgr = trained_models["mlp"]
    mean = lambda n: mgr.predict_proba(mgr.build_inputs(parse_pcap(pcap_files[n][0]).flows)).mean()  # noqa: E731
    assert mean("syn_flood") > mean("benign_traffic")


def test_hybrid_alerts_include_model_output_and_attribution(trained_models, pcap_files):
    mgr = trained_models["lstm"]
    pipe = DetectionPipeline(mgr, RuleThresholds(), 0.5, 0.8)
    res = pipe.run(parse_pcap(pcap_files["syn_flood"][0]))
    assert res.ml_available and res.ml_architecture == "lstm"
    flood = next(a for a in res.alerts if a["category"] == "SYN Flood")
    assert flood["dl_prediction"] in {"Attack", "Benign"} and 0 <= flood["confidence"] <= 1
    assert flood["ml_explanation"]["top_features"] and flood["ml_explanation"]["method"] == "occlusion_mean_baseline"
    arp = parse_pcap(pcap_files["arp_spoofing"][0])
    arp_alert = next(a for a in pipe.run(arp).alerts if a["category"] == "ARP Spoofing")
    assert arp_alert["dl_prediction"] == "Not applicable"


def test_model_artifacts_saved(trained_models):
    d = trained_models["mlp"].model_dir / "mlp"
    for f in ("model.pth", "scaler.pkl", "feature_schema.json", "label_mapping.json", "metadata.json",
              "metrics.json", "metrics.csv", "history.csv"):
        assert (d / f).exists(), f


# ----------------------------------------------------------------- performance
class _NoModel:
    available = False
    bundle = None


def test_performance_latency_budget(pcap_files, trained_models):
    path = pcap_files["syn_flood"][0]
    t = time.perf_counter()
    parsed = parse_pcap(path)
    pcap_ms = (time.perf_counter() - t) * 1000
    res = DetectionPipeline(trained_models["mlp"], RuleThresholds()).run(parsed)
    tm = res.timings
    print(f"\npcap={pcap_ms:.1f}ms extract={tm['flow_extraction_ms']}ms rules={tm['rule_engine_ms']}ms "
          f"ml={tm['ml_inference_ms']}ms per-flow={tm['per_flow_total_ms']}ms")
    # generous bounds so the test is stable on slow lab machines
    assert pcap_ms < 30_000
    assert tm["flow_extraction_ms"] < 5_000 and tm["rule_engine_ms"] < 5_000
    assert tm["ml_inference_ms"] > 0 and tm["per_flow_total_ms"] < 50
