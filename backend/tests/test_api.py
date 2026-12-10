"""API integration and input-validation tests."""
from __future__ import annotations

import pytest


def upload(client, path, name=None, content=None):
    data = content if content is not None else path.read_bytes()
    return client.post("/api/analyze/pcap", files={"file": (name or path.name, data, "application/octet-stream")})


def assert_error(resp, status):
    assert resp.status_code == status
    body = resp.json()
    assert set(body) == {"error"} and body["error"]["code"] == status and body["error"]["message"]


def test_health(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok" and body["database"] is True and body["ml_available"] is False


def test_models_status_without_model(client):
    r = client.get("/api/models/status")
    assert r.status_code == 200
    body = r.json()
    assert body["available"] is False and "unavailable" in body["reason"].lower()


def test_upload_valid_pcap(client, pcap_files):
    r = upload(client, pcap_files["syn_flood"][0])
    assert r.status_code == 201
    job = r.json()
    assert job["status"] == "completed" and job["packet_count"] > 3000
    assert job["alert_count"] >= 1 and job["ml_available"] is False
    assert {"parse_read_ms", "rule_engine_ms", "total_ms"} <= set(job["timings"])


def test_invalid_extension(client, tmp_path):
    f = tmp_path / "notes.txt"
    f.write_bytes(b"hello")
    assert_error(upload(client, f), 400)


def test_wrong_content_with_pcap_extension(client):
    assert_error(client.post("/api/analyze/pcap", files={"file": ("fake.pcap", b"this is not a capture", "x")}), 415)


def test_empty_file(client):
    assert_error(client.post("/api/analyze/pcap", files={"file": ("empty.pcap", b"", "x")}), 400)


def test_malformed_pcap(client):
    # valid magic number, truncated / garbage body
    assert_error(client.post("/api/analyze/pcap",
                             files={"file": ("bad.pcap", bytes.fromhex("d4c3b2a1") + b"\x00" * 10, "x")}), 422)


def test_oversized_upload(client):
    big = bytes.fromhex("d4c3b2a1") + b"\x00" * (7 * 1024 * 1024)
    assert_error(client.post("/api/analyze/pcap", files={"file": ("big.pcap", big, "x")}), 413)


def test_filename_is_sanitised(client, pcap_files):
    r = upload(client, pcap_files["benign_traffic"][0], name="../../evil name.pcap")
    assert r.status_code == 201
    fn = r.json()["filename"]
    assert "/" not in fn and ".." not in fn.replace("evil", "") and " " not in fn


def test_missing_file_field_gives_consistent_error(client):
    r = client.post("/api/analyze/pcap")
    assert_error(r, 422)


def test_alert_listing_pagination_and_filters(client, pcap_files):
    job = upload(client, pcap_files["port_scan"][0]).json()
    r = client.get("/api/alerts", params={"job_id": job["id"], "page_size": 1})
    body = r.json()
    assert r.status_code == 200 and body["total"] == job["alert_count"] >= 1
    assert len(body["items"]) == 1 and body["pages"] == body["total"]
    r2 = client.get("/api/alerts", params={"job_id": job["id"], "category": "port scan"})
    assert r2.json()["total"] >= 1 and all(a["category"] == "Port Scan" for a in r2.json()["items"])
    assert client.get("/api/alerts", params={"severity": "Bogus"}).status_code == 422
    assert client.get("/api/alerts", params={"page": 0}).status_code == 422


def test_alert_detail(client, pcap_files):
    job = upload(client, pcap_files["syn_flood"][0]).json()
    alert = client.get("/api/alerts", params={"job_id": job["id"], "category": "SYN Flood"}).json()["items"][0]
    r = client.get(f"/api/alerts/{alert['id']}")
    assert r.status_code == 200
    d = r.json()
    for key in ("category", "severity", "src_ip", "dst_ip", "detected_at", "rules", "features",
                "dl_prediction", "confidence", "explanation", "recommended_action"):
        assert key in d
    assert d["dl_prediction"] == "Unavailable" and d["confidence"] is None
    assert "unavailable" in d["explanation"].lower()
    assert d["rules"][0]["threshold"] == 100


def test_alert_not_found(client):
    assert_error(client.get("/api/alerts/99999999"), 404)


def test_metrics_summary_and_traffic(client, pcap_files):
    upload(client, pcap_files["udp_flood"][0])
    s = client.get("/api/metrics/summary").json()
    assert s["total_packets"] > 0 and s["total_flows"] > 0 and s["total_alerts"] >= 1
    assert set(s["severity_distribution"]) == {"Low", "Medium", "High", "Critical"}
    assert "UDP" in s["protocol_distribution"] and s["ml"]["available"] is False
    t = client.get("/api/metrics/traffic").json()
    assert t["points"] and {"timestamp", "packets", "bytes"} <= set(t["points"][0])


def test_live_capture_disabled_by_default(client):
    r = client.post("/api/analyze/live", json={"interface": "eth0", "duration_seconds": 1, "max_packets": 10})
    assert_error(r, 403)


def test_unknown_route_uses_error_format(client):
    assert_error(client.get("/api/nope"), 404)
