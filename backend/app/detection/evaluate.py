"""Evaluation utilities and CLI: accuracy, precision, recall, F1, FPR, confusion matrix, latency."""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any, Callable

import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))


def compute_metrics(y_true: np.ndarray, y_prob: np.ndarray, threshold: float = 0.5) -> dict[str, Any]:
    y_pred = (y_prob >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    out: dict[str, Any] = {
        "samples": int(len(y_true)), "threshold": threshold,
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "false_positive_rate": float(fp / (fp + tn)) if (fp + tn) else 0.0,
        "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp),
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
    }
    out["roc_auc"] = float(roc_auc_score(y_true, y_prob)) if len(np.unique(y_true)) == 2 else None
    return out


def measure_latency(infer: Callable[[np.ndarray], np.ndarray], inputs: np.ndarray, max_samples: int = 200) -> dict[str, Any]:
    """Milliseconds per flow: one-at-a-time and batched."""
    n = min(len(inputs), max_samples)
    if n == 0:
        return {"samples": 0}
    infer(inputs[:1])  # warm-up
    t = time.perf_counter()
    for i in range(n):
        infer(inputs[i:i + 1])
    single = (time.perf_counter() - t) / n * 1000
    t = time.perf_counter()
    infer(inputs[:n])
    batched = (time.perf_counter() - t) / n * 1000
    return {"samples": n, "single_flow_ms": single, "batched_ms_per_flow": batched}


def save_results(out_dir: Path, stem: str, payload: dict[str, Any]) -> None:
    """Write <stem>.json and a flattened <stem>.csv."""
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / f"{stem}.json").write_text(json.dumps(payload, indent=2, default=str))
    pd.json_normalize(payload).to_csv(out_dir / f"{stem}.csv", index=False)


def main(argv: list[str] | None = None) -> int:
    from app.detection import train as T
    from app.detection.dl_model import load_bundle, make_windows, predict_array, predict_inputs, preprocess_frame, resolve_device

    ap = argparse.ArgumentParser(description="Re-evaluate a saved model on its held-out test split")
    ap.add_argument("--model-dir", type=Path, required=True, help="e.g. data/models/lstm")
    ap.add_argument("--source", choices=["synthetic", "cicids2017", "unsw-nb15"], default=None)
    ap.add_argument("--csv", type=Path, default=None)
    ap.add_argument("--max-rows", type=int, default=None)
    ap.add_argument("--device", default="cpu")
    a = ap.parse_args(argv)

    device = resolve_device(a.device)
    bundle = load_bundle(a.model_dir, device)
    targs = bundle.metadata["args"]
    source = a.source or targs["source"]
    csv = a.csv or Path(targs["csv"])
    df, y, _ = T.load_dataset(source, csv, a.max_rows if a.max_rows is not None else targs.get("max_rows"))
    _, _, te = T.split_indices(y, targs["seed"], targs["test_size"], targs["val_size"])
    X = bundle.scaler.transform(preprocess_frame(df)).astype(np.float32)
    probs = predict_array(bundle.model, X[te], bundle.cfg, device)
    metrics = compute_metrics(y[te], probs)
    inputs = make_windows(X[te], bundle.cfg["seq_len"])[:500] if bundle.cfg["arch"] == "lstm" else X[te][:500]
    inputs = np.ascontiguousarray(inputs)
    latency = measure_latency(lambda b: predict_inputs(bundle.model, b, device), inputs)
    save_results(a.model_dir, "evaluation", {"architecture": bundle.cfg["arch"], "test": metrics, "latency": latency})
    print(json.dumps({"test": metrics, "latency": latency}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
