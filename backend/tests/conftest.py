"""Test fixtures. Environment is set BEFORE the app is imported (settings are cached)."""
from __future__ import annotations

import os
import random
import sys
import tempfile
from pathlib import Path

_TMP = Path(tempfile.mkdtemp(prefix="nids_test_"))
os.environ.update({
    "DATABASE_URL": f"sqlite:///{_TMP / 'test.db'}",
    "MODEL_DIR": str(_TMP / "no_models"),     # empty: API must work without ML
    "MAX_UPLOAD_MB": "5",
    "LIVE_CAPTURE_ENABLED": "false",
    "LOG_LEVEL": "WARNING",
})
ROOT = Path(__file__).resolve().parents[2]
for p in (ROOT / "scripts", ROOT / "backend", Path("/scripts"), Path("/app")):
    if p.exists():
        sys.path.insert(0, str(p))

import pandas as pd  # noqa: E402
import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from scapy.utils import wrpcap  # noqa: E402

import generate_sample_pcap as gen  # noqa: E402


@pytest.fixture(scope="session")
def scenarios():
    """{name: (packets, expected_categories)} from the real generator (seeded)."""
    return gen.build_scenarios(seed=42)


@pytest.fixture(scope="session")
def pcap_files(scenarios, tmp_path_factory):
    d = tmp_path_factory.mktemp("pcaps")
    out = {}
    for name, (packets, expected) in scenarios.items():
        path = d / f"{name}.pcap"
        wrpcap(str(path), packets)
        out[name] = (path, expected)
    return out


@pytest.fixture(scope="session")
def client():
    from app.main import app
    with TestClient(app) as c:   # runs lifespan: init_db + model manager
        yield c


@pytest.fixture(scope="session")
def trained_models(tmp_path_factory):
    """Train tiny MLP + LSTM models on a small synthetic dataset (offline, a few seconds)."""
    from app.detection import train as T
    from app.detection.dl_model import ModelManager
    from app.ingestion.pcap_parser import FEATURE_NAMES

    rng = random.Random(7)
    rows = []
    for _ in range(2):
        rows += gen._episode_rows(gen.benign_traffic(rng, gen.T0, 60, 150), 0, "benign")
    rows += gen._episode_rows(gen.port_scan_traffic(rng, gen.T0, tcp_ports=list(range(1, 150)),
                                                    udp_ports=list(range(1, 40))), 1, "port_scan")
    rows += gen._episode_rows(gen.syn_flood_traffic(rng, gen.T0, count=400), 1, "syn_flood")
    rows += gen._episode_rows(gen.udp_flood_traffic(rng, gen.T0, count=800, sport_pool=40), 1, "udp_flood")
    df = pd.DataFrame(rows)
    y = df["label"].to_numpy()
    feats = df[list(FEATURE_NAMES)]

    root = tmp_path_factory.mktemp("models")
    args = T.parse_args(["--epochs", "8", "--seq-len", "4", "--hidden-dim", "16", "--num-layers", "1",
                         "--batch-size", "64", "--output-dir", str(root)])
    for arch in ("mlp", "lstm"):
        T.train_one(arch, feats, y, [], args, root)
    managers = {a: ModelManager(str(root), a) for a in ("mlp", "lstm")}
    assert all(m.load() for m in managers.values())
    return managers
