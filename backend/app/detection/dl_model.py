"""PyTorch LSTM / MLP classifiers, shared preprocessing, bundle I/O and inference manager."""
from __future__ import annotations

import json
import logging
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
import torch
from torch import nn
from torch.utils.data import Dataset

from app.ingestion.pcap_parser import FEATURE_NAMES, flows_to_matrix

logger = logging.getLogger("nids.ml")
N_FEATURES = len(FEATURE_NAMES)


# ---------------------------------------------------------------- preprocessing
def preprocess_frame(data: pd.DataFrame | np.ndarray) -> np.ndarray:
    """Stateless step shared by training and inference: NaN/inf -> 0, clip >= 0, log1p."""
    if isinstance(data, pd.DataFrame):
        missing = [c for c in FEATURE_NAMES if c not in data.columns]
        if missing:
            raise ValueError(f"Missing feature columns: {missing}")
        arr = data[list(FEATURE_NAMES)].to_numpy(dtype=np.float64)
    else:
        arr = np.asarray(data, dtype=np.float64)
        if arr.ndim != 2 or arr.shape[1] != N_FEATURES:
            raise ValueError(f"Expected (N, {N_FEATURES}) matrix, got {arr.shape}")
    arr = np.nan_to_num(arr, nan=0.0, posinf=0.0, neginf=0.0)
    return np.log1p(np.clip(arr, 0.0, None)).astype(np.float32)


def make_windows(X: np.ndarray, seq_len: int) -> np.ndarray:
    """(N, F) -> (N, L, F) read-only view; window i = rows i-L+1..i, left-padded with row 0."""
    if len(X) == 0:
        return np.empty((0, seq_len, X.shape[1] if X.ndim == 2 else N_FEATURES), dtype=np.float32)
    pad = np.concatenate([np.repeat(X[:1], seq_len - 1, axis=0), X], axis=0)
    return np.lib.stride_tricks.sliding_window_view(pad, (seq_len, X.shape[1]))[:, 0]


# ---------------------------------------------------------------- architectures
class LSTMClassifier(nn.Module):
    def __init__(self, input_dim: int, hidden_dim: int = 64, num_layers: int = 2, dropout: float = 0.3):
        super().__init__()
        self.lstm = nn.LSTM(input_dim, hidden_dim, num_layers=num_layers, batch_first=True,
                            dropout=dropout if num_layers > 1 else 0.0)
        self.drop = nn.Dropout(dropout)
        self.fc = nn.Linear(hidden_dim, 1)

    def forward(self, x: torch.Tensor) -> torch.Tensor:  # x: (B, L, F) -> logits (B,)
        out, _ = self.lstm(x)
        return self.fc(self.drop(out[:, -1, :])).squeeze(-1)


class MLPClassifier(nn.Module):
    def __init__(self, input_dim: int, hidden: list[int], dropout: float = 0.3):
        super().__init__()
        layers: list[nn.Module] = []
        prev = input_dim
        for h in hidden:
            layers += [nn.Linear(prev, h), nn.ReLU(), nn.Dropout(dropout)]
            prev = h
        layers.append(nn.Linear(prev, 1))
        self.net = nn.Sequential(*layers)

    def forward(self, x: torch.Tensor) -> torch.Tensor:  # x: (B, F) -> logits (B,)
        return self.net(x).squeeze(-1)


def build_model(cfg: dict[str, Any]) -> nn.Module:
    if cfg["arch"] == "lstm":
        return LSTMClassifier(cfg["input_dim"], cfg["hidden_dim"], cfg["num_layers"], cfg["dropout"])
    if cfg["arch"] == "mlp":
        return MLPClassifier(cfg["input_dim"], list(cfg["mlp_hidden"]), cfg["dropout"])
    raise ValueError(f"Unknown architecture: {cfg['arch']}")


class WindowDataset(Dataset):
    """Lazily yields (window, label) without materialising (N, L, F)."""

    def __init__(self, X: np.ndarray, y: np.ndarray, seq_len: int):
        self.view, self.y = make_windows(X, seq_len), y.astype(np.float32)

    def __len__(self) -> int:
        return len(self.y)

    def __getitem__(self, i: int):
        return torch.from_numpy(np.array(self.view[i])), torch.tensor(self.y[i])


def predict_inputs(model: nn.Module, inputs: np.ndarray, device: torch.device, batch_size: int = 1024) -> np.ndarray:
    """Attack probabilities for already-shaped inputs ((N,F) for MLP, (N,L,F) for LSTM)."""
    model.eval()
    out: list[np.ndarray] = []
    with torch.no_grad():
        for s in range(0, len(inputs), batch_size):
            t = torch.from_numpy(np.ascontiguousarray(inputs[s:s + batch_size], dtype=np.float32)).to(device)
            out.append(torch.sigmoid(model(t)).cpu().numpy())
    return np.concatenate(out) if out else np.empty(0, dtype=np.float32)


def predict_array(model: nn.Module, X: np.ndarray, cfg: dict[str, Any], device: torch.device,
                  batch_size: int = 1024) -> np.ndarray:
    """Probabilities from a scaled (N, F) matrix, building windows for the LSTM."""
    inputs = make_windows(X, cfg["seq_len"]) if cfg["arch"] == "lstm" else X
    return predict_inputs(model, inputs, device, batch_size)


def resolve_device(name: str) -> torch.device:
    if name == "cuda" and not torch.cuda.is_available():
        logger.warning("CUDA requested but unavailable; using CPU")
        return torch.device("cpu")
    if name == "auto":
        return torch.device("cuda" if torch.cuda.is_available() else "cpu")
    return torch.device(name)


# ---------------------------------------------------------------- bundle I/O
@dataclass
class ModelBundle:
    model: nn.Module
    scaler: Any
    cfg: dict[str, Any]
    metadata: dict[str, Any]
    metrics: dict[str, Any]
    device: torch.device


def load_bundle(directory: Path, device: torch.device) -> ModelBundle:
    schema = json.loads((directory / "feature_schema.json").read_text())
    if schema.get("features") != list(FEATURE_NAMES):
        raise ValueError("Saved feature schema does not match the current FEATURE_NAMES; retrain the model")
    metadata = json.loads((directory / "metadata.json").read_text())
    cfg = metadata["config"]
    model = build_model(cfg)
    model.load_state_dict(torch.load(directory / "model.pth", map_location=device, weights_only=True))
    model.to(device).eval()
    scaler = joblib.load(directory / "scaler.pkl")  # NOTE: pickle; only load files you trained yourself
    mpath = directory / "metrics.json"
    metrics = json.loads(mpath.read_text()) if mpath.exists() else {}
    return ModelBundle(model, scaler, cfg, metadata, metrics, device)


# ---------------------------------------------------------------- inference manager
class ModelManager:
    """Loads the active model if present; the app works without it."""

    def __init__(self, model_dir: str, active: str = "lstm", device: str = "cpu", threshold: float = 0.5):
        self.model_dir, self.active, self.device_name, self.threshold = Path(model_dir), active, device, threshold
        self.bundle: ModelBundle | None = None
        self.reason: str | None = "Model not loaded"

    @property
    def available(self) -> bool:
        return self.bundle is not None

    def load(self) -> bool:
        directory = self.model_dir / self.active
        try:
            if not (directory / "model.pth").exists():
                raise FileNotFoundError(f"No trained '{self.active}' model in {directory}")
            self.bundle = load_bundle(directory, resolve_device(self.device_name))
            self.reason = None
            logger.info("Loaded %s model from %s", self.active, directory)
        except Exception as exc:  # noqa: BLE001
            self.bundle, self.reason = None, f"ML detection unavailable: {exc}"
            logger.warning(self.reason)
        return self.available

    def architectures(self) -> list[str]:
        if not self.model_dir.exists():
            return []
        return sorted(p.name for p in self.model_dir.iterdir() if (p / "model.pth").exists())

    def status(self) -> dict[str, Any]:
        b = self.bundle
        return {
            "available": self.available, "reason": self.reason, "active_model": self.active,
            "architecture": b.cfg["arch"] if b else None, "model_dir": str(self.model_dir),
            "trained_at": b.metadata.get("trained_at") if b else None,
            "seq_len": b.cfg.get("seq_len") if b else None,
            "feature_count": N_FEATURES if b else None,
            "test_metrics": (b.metrics.get("test") if b else None),
            "available_architectures": self.architectures(), "ml_threshold": self.threshold,
        }

    def build_inputs(self, flows: list[dict[str, Any]]) -> np.ndarray:
        """Scaled model inputs aligned with `flows`. LSTM windows are per source IP, time-ordered."""
        assert self.bundle is not None
        X = self.bundle.scaler.transform(preprocess_frame(flows_to_matrix(flows))).astype(np.float32)
        if self.bundle.cfg["arch"] != "lstm":
            return X
        L = self.bundle.cfg["seq_len"]
        out = np.zeros((len(flows), L, N_FEATURES), dtype=np.float32)
        groups: dict[str, list[int]] = defaultdict(list)
        for i, f in enumerate(flows):
            groups[f["src_ip"]].append(i)
        for idx in groups.values():
            idx.sort(key=lambda i: flows[i]["start_ts"])
            out[idx] = make_windows(X[idx], L)
        return out

    def predict_proba(self, inputs: np.ndarray) -> np.ndarray:
        assert self.bundle is not None
        return predict_inputs(self.bundle.model, inputs, self.bundle.device)
