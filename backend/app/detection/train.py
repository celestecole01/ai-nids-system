"""Training CLI for LSTM / MLP intrusion classifiers.

    python backend/app/detection/train.py --source synthetic --model both
    python backend/app/detection/train.py --source cicids2017 --csv /path/to/MachineLearningCVE --max-rows 200000
    python backend/app/detection/train.py --source unsw-nb15 --csv /path/UNSW_NB15_training-set.csv
"""
from __future__ import annotations

import argparse
import copy
import json
import logging
import os
import random
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import joblib  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
import sklearn  # noqa: E402
import torch  # noqa: E402
from sklearn.model_selection import train_test_split  # noqa: E402
from sklearn.preprocessing import StandardScaler  # noqa: E402
from torch import nn  # noqa: E402
from torch.utils.data import DataLoader, TensorDataset  # noqa: E402

from app.detection.dl_model import (WindowDataset, build_model, make_windows, predict_array,  # noqa: E402
                                    predict_inputs, preprocess_frame, resolve_device)
from app.detection.evaluate import compute_metrics, measure_latency, save_results  # noqa: E402
from app.ingestion.pcap_parser import FEATURE_NAMES  # noqa: E402

logger = logging.getLogger("nids.train")
REPO_ROOT = Path(__file__).resolve().parents[3]


# ====================================================================== datasets
def _read_csvs(path: Path, max_rows: int | None) -> pd.DataFrame:
    files = sorted(path.glob("*.csv")) if path.is_dir() else [path]
    if not files or not all(f.exists() for f in files):
        raise FileNotFoundError(f"No CSV found at {path}")
    per_file = max(max_rows // len(files), 1) if max_rows else None  # even sample across day-files
    frames = []
    for f in files:
        df = pd.read_csv(f, nrows=per_file, low_memory=False, encoding_errors="replace")
        df.columns = [str(c).strip() for c in df.columns]
        frames.append(df)
    return pd.concat(frames, ignore_index=True)


def _lower_map(df: pd.DataFrame) -> dict[str, str]:
    return {c.lower(): c for c in df.columns}


def _raw(df: pd.DataFrame, *names: str) -> pd.Series:
    lm = _lower_map(df)
    for n in names:
        if n.lower() in lm:
            return df[lm[n.lower()]]
    raise ValueError(f"Missing required column (any of {names}). First columns present: {list(df.columns)[:12]}")


def _num(df: pd.DataFrame, *names: str) -> pd.Series:
    s = pd.to_numeric(_raw(df, *names), errors="coerce")
    return s.replace([np.inf, -np.inf], np.nan).fillna(0.0)


def _div(a: pd.Series, b: pd.Series) -> pd.Series:
    return (a / b.where(b > 0)).fillna(0.0)


def _binary_labels(series: pd.Series) -> pd.Series:
    """0 = benign, 1 = attack, NaN = unusable. Handles 0/1 numerics and BENIGN/Normal/attack strings."""
    num = pd.to_numeric(series, errors="coerce")
    if num.notna().mean() > 0.9:
        return (num != 0).astype(float).where(num.notna())
    s = series.astype(str).str.lower().str.replace(r"[^a-z0-9 ]", "", regex=True).str.strip()
    s = s.where(~s.isin({"", "nan", "none"}))
    return (~s.isin({"benign", "normal"})).astype(float).where(s.notna())


def map_synthetic(df: pd.DataFrame):
    missing = [c for c in list(FEATURE_NAMES) + ["label"] if c not in df.columns]
    if missing:
        raise ValueError(f"Synthetic CSV lacks required columns: {missing}")
    return df[list(FEATURE_NAMES)].copy(), _binary_labels(df["label"]), []


def map_cicids(df: pd.DataFrame):
    fwd, bwd = _num(df, "Total Fwd Packets", "Total Fwd Packet"), _num(df, "Total Backward Packets", "Total Bwd Packets")
    fb = _num(df, "Total Length of Fwd Packets", "Total Length of Fwd Packet")
    bb = _num(df, "Total Length of Bwd Packets", "Total Length of Bwd Packet")
    proto = _num(df, "Protocol")
    total, tbytes = fwd + bwd, fb + bb
    out = pd.DataFrame({
        "flow_duration": _num(df, "Flow Duration") / 1e6,   # microseconds -> seconds
        "fwd_packets": fwd, "bwd_packets": bwd, "total_packets": total, "total_bytes": tbytes,
        "avg_packet_size": _div(tbytes, total),
        "packet_rate": _num(df, "Flow Packets/s"), "byte_rate": _num(df, "Flow Bytes/s"),
        "syn_count": _num(df, "SYN Flag Count"), "ack_count": _num(df, "ACK Flag Count"),
        "rst_count": _num(df, "RST Flag Count"), "fin_count": _num(df, "FIN Flag Count"),
        "udp_packets": total.where(proto == 17, 0.0), "tcp_packets": total.where(proto == 6, 0.0),
        "unique_dst_ports": 1.0,                             # not available per flow
        "iat_mean": _num(df, "Flow IAT Mean") / 1e6, "iat_std": _num(df, "Flow IAT Std") / 1e6,
        "iat_max": _num(df, "Flow IAT Max") / 1e6, "iat_min": _num(df, "Flow IAT Min") / 1e6,
    })
    return out, _binary_labels(_raw(df, "Label")), ["unique_dst_ports"]


def map_unsw(df: pd.DataFrame):
    sp, dp = _num(df, "spkts"), _num(df, "dpkts")
    sb, db = _num(df, "sbytes"), _num(df, "dbytes")
    dur = _num(df, "dur")
    total, tbytes = sp + dp, sb + db
    proto = _raw(df, "proto").astype(str).str.lower()
    state = _raw(df, "state").astype(str).str.upper()
    iat = (_num(df, "sinpkt") + _num(df, "dinpkt")) / 2000.0       # ms -> s
    jit = (_num(df, "sjit") + _num(df, "djit")) / 2000.0
    zeros = pd.Series(0.0, index=df.index)
    out = pd.DataFrame({
        "flow_duration": dur, "fwd_packets": sp, "bwd_packets": dp, "total_packets": total, "total_bytes": tbytes,
        "avg_packet_size": _div(tbytes, total), "packet_rate": _div(total, dur), "byte_rate": _div(tbytes, dur),
        "syn_count": zeros, "ack_count": zeros,
        "rst_count": (state == "RST").astype(float), "fin_count": (state == "FIN").astype(float),
        "udp_packets": total.where(proto == "udp", 0.0), "tcp_packets": total.where(proto == "tcp", 0.0),
        "unique_dst_ports": 1.0, "iat_mean": iat, "iat_std": jit, "iat_max": zeros, "iat_min": zeros,
    })
    approx = ["syn_count", "ack_count", "rst_count", "fin_count", "unique_dst_ports", "iat_max", "iat_min"]
    return out, _binary_labels(_raw(df, "label")), approx


def load_dataset(source: str, csv: Path, max_rows: int | None):
    """Return (features_df in FEATURE_NAMES order, int labels, approximated feature list)."""
    df = _read_csvs(Path(csv), max_rows)
    mapper = {"synthetic": map_synthetic, "cicids2017": map_cicids, "unsw-nb15": map_unsw}[source]
    feats, labels, approx = mapper(df)
    keep = labels.notna()
    if (~keep).any():
        logger.warning("Dropping %d rows with unusable labels", int((~keep).sum()))
    feats, labels = feats[keep].reset_index(drop=True), labels[keep].astype(np.int64).to_numpy()
    if list(feats.columns) != list(FEATURE_NAMES):
        raise ValueError("Mapped columns do not match the shared feature schema")
    if len(labels) == 0 or len(np.unique(labels)) < 2:
        raise ValueError("Dataset must contain both benign and attack rows")
    if approx:
        logger.warning("Approximated/unavailable features for %s: %s (see README limitations)", source, approx)
    return feats, labels, approx


# ====================================================================== training
def seed_everything(seed: int) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    torch.cuda.manual_seed_all(seed)
    torch.backends.cudnn.deterministic = True
    torch.backends.cudnn.benchmark = False


def split_indices(y: np.ndarray, seed: int, test_size: float, val_size: float):
    idx = np.arange(len(y))
    trv, te = train_test_split(idx, test_size=test_size, stratify=y, random_state=seed)
    tr, va = train_test_split(trv, test_size=val_size / (1 - test_size), stratify=y[trv], random_state=seed)
    return np.sort(tr), np.sort(va), np.sort(te)  # sorted: keeps original row order for LSTM windows


def _loader(X: np.ndarray, y: np.ndarray, cfg: dict[str, Any], batch: int, shuffle: bool, seed: int) -> DataLoader:
    if cfg["arch"] == "lstm":
        ds = WindowDataset(X, y, cfg["seq_len"])
    else:
        ds = TensorDataset(torch.from_numpy(X), torch.from_numpy(y.astype(np.float32)))
    g = torch.Generator().manual_seed(seed)
    return DataLoader(ds, batch_size=batch, shuffle=shuffle, generator=g if shuffle else None)


def _run_epoch(model, loader, crit, opt, device) -> float:
    train = opt is not None
    model.train(train)
    total, n = 0.0, 0
    with torch.set_grad_enabled(train):
        for xb, yb in loader:
            xb, yb = xb.to(device), yb.to(device)
            loss = crit(model(xb), yb)
            if train:
                opt.zero_grad()
                loss.backward()
                nn.utils.clip_grad_norm_(model.parameters(), 1.0)
                opt.step()
            total += loss.item() * len(yb)
            n += len(yb)
    return total / max(n, 1)


def train_one(arch: str, df: pd.DataFrame, y: np.ndarray, approx: list[str], args: argparse.Namespace,
              root: Path) -> dict[str, Any]:
    seed_everything(args.seed)
    device = resolve_device(args.device)
    out_dir = root / arch
    out_dir.mkdir(parents=True, exist_ok=True)

    tr, va, te = split_indices(y, args.seed, args.test_size, args.val_size)
    raw = preprocess_frame(df)
    scaler = StandardScaler().fit(raw[tr])                  # fit on TRAIN ONLY (no leakage)
    X = scaler.transform(raw).astype(np.float32)

    cfg = {"arch": arch, "input_dim": len(FEATURE_NAMES), "hidden_dim": args.hidden_dim,
           "num_layers": args.num_layers, "dropout": args.dropout, "seq_len": args.seq_len,
           "mlp_hidden": [int(h) for h in args.mlp_hidden.split(",") if h]}
    model = build_model(cfg).to(device)

    n_pos = int(y[tr].sum())
    pos_weight = torch.tensor([(len(tr) - n_pos) / max(n_pos, 1)], dtype=torch.float32, device=device)
    crit = nn.BCEWithLogitsLoss(pos_weight=pos_weight)      # class-imbalance handling
    opt = (torch.optim.Adam(model.parameters(), lr=args.lr) if args.optimizer == "adam"
           else torch.optim.SGD(model.parameters(), lr=args.lr, momentum=0.9))

    tl = _loader(X[tr], y[tr], cfg, args.batch_size, True, args.seed)
    vl = _loader(X[va], y[va], cfg, args.batch_size, False, args.seed)

    history, best_loss, best_state, best_epoch, stale = [], float("inf"), None, 0, 0
    for epoch in range(1, args.epochs + 1):
        tr_loss = _run_epoch(model, tl, crit, opt, device)
        va_loss = _run_epoch(model, vl, crit, None, device)
        vm = compute_metrics(y[va], predict_array(model, X[va], cfg, device))
        history.append({"epoch": epoch, "train_loss": tr_loss, "val_loss": va_loss,
                        "val_accuracy": vm["accuracy"], "val_f1": vm["f1"]})
        logger.info("[%s] epoch %d train=%.4f val=%.4f val_f1=%.4f", arch, epoch, tr_loss, va_loss, vm["f1"])
        if va_loss < best_loss - 1e-4:
            best_loss, best_epoch, stale = va_loss, epoch, 0
            best_state = copy.deepcopy(model.state_dict())
            torch.save(best_state, out_dir / "checkpoint_best.pth")   # checkpoint on every improvement
        else:
            stale += 1
            if stale >= args.patience:
                logger.info("[%s] early stopping at epoch %d (best %d)", arch, epoch, best_epoch)
                break

    assert best_state is not None
    model.load_state_dict(best_state)
    torch.save(best_state, out_dir / "model.pth")
    joblib.dump(scaler, out_dir / "scaler.pkl")

    val_m = compute_metrics(y[va], predict_array(model, X[va], cfg, device))
    test_m = compute_metrics(y[te], predict_array(model, X[te], cfg, device))
    sample = make_windows(X[te], cfg["seq_len"])[:500] if arch == "lstm" else X[te][:500]
    latency = measure_latency(lambda b: predict_inputs(model, b, device), np.ascontiguousarray(sample))

    (out_dir / "feature_schema.json").write_text(json.dumps({
        "features": list(FEATURE_NAMES),
        "preprocessing": "nan/inf->0; clip>=0; log1p; StandardScaler(fit on train split only)"}, indent=2))
    (out_dir / "label_mapping.json").write_text(json.dumps({"0": "Benign", "1": "Attack"}, indent=2))
    meta = {
        "trained_at": datetime.now(timezone.utc).isoformat(), "config": cfg, "device": str(device),
        "seed": args.seed, "source": args.source, "approximated_features": approx,
        "rows": int(len(y)), "split_sizes": {"train": len(tr), "val": len(va), "test": len(te)},
        "class_balance_train": {"benign": len(tr) - n_pos, "attack": n_pos},
        "best_epoch": best_epoch, "epochs_run": len(history),
        "versions": {"torch": torch.__version__, "sklearn": sklearn.__version__, "numpy": np.__version__},
        "args": {k: (str(v) if isinstance(v, Path) else v) for k, v in vars(args).items()},
    }
    (out_dir / "metadata.json").write_text(json.dumps(meta, indent=2))
    pd.DataFrame(history).to_csv(out_dir / "history.csv", index=False)
    (out_dir / "history.json").write_text(json.dumps(history, indent=2))
    save_results(out_dir, "metrics", {"architecture": arch, "val": val_m, "test": test_m, "latency": latency})
    logger.info("[%s] TEST acc=%.4f P=%.4f R=%.4f F1=%.4f FPR=%.4f", arch, test_m["accuracy"], test_m["precision"],
                test_m["recall"], test_m["f1"], test_m["false_positive_rate"])
    return {"architecture": arch, "best_epoch": best_epoch, **{k: test_m[k] for k in
            ("accuracy", "precision", "recall", "f1", "false_positive_rate")},
            "latency_single_flow_ms": latency.get("single_flow_ms"),
            "latency_batched_ms_per_flow": latency.get("batched_ms_per_flow")}


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Train LSTM/MLP binary intrusion classifiers")
    ap.add_argument("--source", choices=["synthetic", "cicids2017", "unsw-nb15"], default="synthetic")
    ap.add_argument("--csv", type=Path, default=REPO_ROOT / "data" / "datasets" / "synthetic_flows.csv",
                    help="CSV file or directory of CSVs")
    ap.add_argument("--model", choices=["lstm", "mlp", "both"], default="both")
    ap.add_argument("--output-dir", type=Path, default=Path(os.environ.get("MODEL_DIR", REPO_ROOT / "data" / "models")))
    ap.add_argument("--epochs", type=int, default=30)
    ap.add_argument("--batch-size", type=int, default=256)
    ap.add_argument("--lr", type=float, default=1e-3)
    ap.add_argument("--optimizer", choices=["adam", "sgd"], default="adam")
    ap.add_argument("--seq-len", type=int, default=10)
    ap.add_argument("--hidden-dim", type=int, default=64)
    ap.add_argument("--num-layers", type=int, default=2)
    ap.add_argument("--dropout", type=float, default=0.3)
    ap.add_argument("--mlp-hidden", default="128,64", help="comma-separated hidden sizes")
    ap.add_argument("--patience", type=int, default=5)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--device", choices=["cpu", "cuda", "auto"], default="cpu")
    ap.add_argument("--max-rows", type=int, default=None, help="cap rows (split evenly across CSV files)")
    ap.add_argument("--test-size", type=float, default=0.2)
    ap.add_argument("--val-size", type=float, default=0.1)
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    args = parse_args(argv)
    df, y, approx = load_dataset(args.source, args.csv, args.max_rows)
    logger.info("Loaded %d rows (%d attacks) from %s", len(y), int(y.sum()), args.source)
    archs = ["lstm", "mlp"] if args.model == "both" else [args.model]
    results = [train_one(a, df, y, approx, args, args.output_dir) for a in archs]
    if len(results) > 1:
        save_results(args.output_dir, "model_comparison", {"source": args.source, "models": results})
        pd.DataFrame(results).to_csv(args.output_dir / "model_comparison_table.csv", index=False)
        print(pd.DataFrame(results).to_string(index=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
