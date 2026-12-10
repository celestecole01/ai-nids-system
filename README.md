# AI-Powered Network Intrusion Detection and Traffic Monitoring System

A hybrid NIDS for a KTU B.Tech mini-project (2024 scheme). It combines a deterministic **rule engine** (port scans, ARP spoofing, SYN/UDP floods, traffic spikes) with **PyTorch LSTM/MLP** flow classifiers. Every alert carries evidence, a model prediction, an explanation and a recommended action. The primary mode is **offline PCAP analysis**. Live capture is optional and disabled by default.

> **Ethics and scope.** All generated attack traffic is synthetic and only written to files. Run live capture only on an isolated lab network that you own or are authorised to monitor. Never point any tool at systems you do not control.

> **Status.** This code was generated and has not been verified on a real machine. Run `pytest -v` first and fix anything that fails before a demonstration.

## 1. Architecture

```
PCAP upload -> validation (extension, size, magic bytes) -> Scapy parser -> bidirectional flows
            -> shared 19-feature schema -> Rule engine (always on)
                                         -> LSTM / MLP (if a trained model exists)
            -> hybrid alerts + explanations -> PostgreSQL -> FastAPI -> React dashboard
```

| Layer | Technology |
|---|---|
| Backend | Python 3.11, FastAPI, Uvicorn, SQLAlchemy 2, Pydantic 2, Scapy 2.6.1 |
| ML | PyTorch 2.5.1 (CPU wheel by default), scikit-learn, pandas, NumPy |
| Database | PostgreSQL 15 |
| Frontend | React 18, Vite, Tailwind CSS, Recharts |
| Ops | Docker, Docker Compose, Pytest, pytest-cov, HTTPX |

The backend starts and works without a trained model. The dashboard then shows **"ML: unavailable"**, and rule alerts report `dl_prediction = "Unavailable"`.

## 2. Install software

### Ubuntu 22.04 / 24.04

```bash
sudo apt update && sudo apt install -y git curl ca-certificates software-properties-common build-essential

# Python 3.11 (neither release ships it as the default python3)
sudo add-apt-repository -y ppa:deadsnakes/ppa && sudo apt update
sudo apt install -y python3.11 python3.11-venv python3.11-dev
python3.11 --version

# Node.js LTS (NodeSource)
curl -fsSL https://deb.nodesource.com/setup_lts.x | sudo -E bash -
sudo apt install -y nodejs
node --version && npm --version

# Docker Engine + Compose plugin
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker $USER && newgrp docker
docker --version && docker compose version

# Wireshark + TShark (answer "Yes" to let non-root users capture)
sudo apt install -y wireshark tshark
tshark --version
git --version
```

### Windows 11 + WSL2

1. In PowerShell (administrator): `wsl --install -d Ubuntu-22.04`, then reboot and create the Linux user.
2. Install **Docker Desktop**, then enable *Settings > Resources > WSL integration* for your Ubuntu distro.
3. Optionally install Wireshark for Windows (`winget install WiresharkFoundation.Wireshark`).
4. Inside the Ubuntu terminal, follow the Ubuntu steps above for Python 3.11, Node, Git and TShark. Skip the Docker Engine install, because Docker Desktop provides it.
5. **Keep the project inside the Linux filesystem** (e.g. `~/ai-nids-system`), not `/mnt/c/...`. This avoids slow I/O and line-ending problems.

Verify with:
```bash
python3.11 --version; node --version; git --version; docker --version; docker compose version; tshark --version
```

## 3. Project setup

```bash
cd ai-nids-system
cp .env.example .env                   # then edit passwords
python3.11 -m venv .venv && source .venv/bin/activate
pip install --upgrade pip
pip install -r backend/requirements.txt
(cd frontend && npm install)
ls data/raw_pcaps data/datasets data/models
```

If you are creating the directories by hand:
```bash
mkdir -p data/raw_pcaps data/datasets data/models scripts
mkdir -p backend/app/ingestion backend/app/detection backend/app/routers backend/tests
mkdir -p frontend/src/api frontend/src/components
```

`.env` holds the PostgreSQL credentials, CORS origins, upload limits, detection thresholds and the live-capture switches. Docker Compose builds `DATABASE_URL` from the `POSTGRES_*` values and the service name `db`.

> `requirements.txt` pulls the **CPU** PyTorch wheel. For CUDA, delete the `--extra-index-url` line, install the matching wheel from pytorch.org, and train with `--device cuda`.

## 4. Generate synthetic traffic

```bash
python scripts/generate_sample_pcap.py --seed 42
```

| File | Content | Expected detection |
|---|---|---|
| `data/raw_pcaps/benign_traffic.pcap` | Web, SSH and DNS sessions plus consistent ARP | No alerts |
| `port_scan.pcap` | TCP SYN probes to ports 1-1024 and UDP probes to ports 1-200 from 192.168.10.66 | Port Scan |
| `arp_spoofing.pcap` | Forged ARP replies claiming the gateway IP from a second MAC | ARP Spoofing, Duplicate ARP Replies |
| `syn_flood.pcap` | 3000 spoofed-source SYNs (203.0.113.0/24) to one service | SYN Flood |
| `udp_flood.pcap` | 4000 UDP packets at about 1600 pkt/s to one port | UDP Flood |
| `traffic_spike.pcap` | Normal traffic with a 2-second TCP data burst | Traffic Spike |
| `manifest.json` | Seed, packet counts, expected categories | n/a |
| `data/datasets/synthetic_flows.csv` | Labelled flows from the same parser (19 features plus `label`, `attack_type`) | Training data |

- Floods and scans may also trigger **Traffic Spike**. That is expected.
- ARP spoofing and traffic spikes are not flow-level, so they are rule-only and absent from the CSV.
- The same seed gives identical traffic. Change it with `--seed`.

## 5. Train and evaluate models

```bash
# Synthetic data, both architectures, comparison report
python backend/app/detection/train.py --source synthetic --model both --epochs 30

# One architecture with custom hyperparameters
python backend/app/detection/train.py --model lstm --seq-len 10 --hidden-dim 128 --num-layers 2 \
    --dropout 0.3 --optimizer adam --lr 0.001 --batch-size 256 --patience 5 --seed 42

python backend/app/detection/train.py --model mlp --mlp-hidden 256,128,64 --optimizer sgd --lr 0.01

# Re-evaluate a saved model on its original held-out test split
python backend/app/detection/evaluate.py --model-dir data/models/lstm
```

| Argument | Default | Meaning |
|---|---|---|
| `--source` | synthetic | `synthetic`, `cicids2017` or `unsw-nb15` |
| `--csv` | synthetic CSV | A CSV file or a directory of CSVs |
| `--model` | both | `lstm`, `mlp` or `both` |
| `--epochs` / `--batch-size` / `--lr` | 30 / 256 / 1e-3 | Training length and step |
| `--optimizer` | adam | `adam` or `sgd` (momentum 0.9) |
| `--seq-len` / `--hidden-dim` / `--num-layers` | 10 / 64 / 2 | LSTM shape |
| `--mlp-hidden` | 128,64 | MLP hidden layer sizes |
| `--dropout` / `--patience` | 0.3 / 5 | Regularisation and early stopping |
| `--device` | cpu | `cpu`, `cuda` or `auto` |
| `--max-rows` | none | Row cap, split evenly across CSV files |
| `--seed` / `--test-size` / `--val-size` | 42 / 0.2 / 0.1 | Reproducible splits |
| `--output-dir` | `data/models` | Root directory for the models |

Each architecture writes to `data/models/<arch>/`:
`model.pth`, `checkpoint_best.pth`, `scaler.pkl`, `feature_schema.json`, `label_mapping.json`, `metadata.json`, `history.csv/json` and `metrics.json/csv`.
Training both also writes `model_comparison.json` and `model_comparison_table.csv`.
Metrics are accuracy, precision, recall, F1, false-positive rate, confusion matrix, ROC-AUC and detection latency (ms per flow).

After training, the running API loads the models with `curl -X POST localhost:8000/api/models/reload` (or restart it). The active model is selected with `ACTIVE_MODEL=lstm|mlp` in `.env`.

Training safeguards:
- Preprocessing: NaN/inf are set to 0, values are clipped at 0, then `log1p` is applied. The `StandardScaler` is fitted on the training split only.
- Class imbalance is handled through `pos_weight` in `BCEWithLogitsLoss`.
- Early stopping tracks validation loss.
- Seeds are fixed for NumPy, PyTorch and the splits.

### CIC-IDS2017 and UNSW-NB15

Download the datasets yourself from their official publishers (not included, because they are large and licensed). Both require internet access once. Afterwards, everything runs offline.

```bash
# CIC-IDS2017: the "MachineLearningCVE" CSVs (headers such as "Flow Duration", "Label")
python backend/app/detection/train.py --source cicids2017 --csv /path/to/MachineLearningCVE \
    --max-rows 300000 --model both

# UNSW-NB15: the headered training/testing set (columns dur, spkts, dpkts, sbytes, state, label ...)
python backend/app/detection/train.py --source unsw-nb15 --csv /path/to/UNSW_NB15_training-set.csv --model both
```

- **Mapping:** the column mapping is in `train.py` (`map_cicids`, `map_unsw`). Missing required columns raise an error that names them, so there is no silent training on incompatible data.
- **Cleaning:** inf and NaN values become 0. Labels are normalised, so BENIGN, Normal and 0 mean benign and anything else means attack. Rows with unusable labels are dropped.
- **Approximated features:** these are logged and saved in `metadata.json`.
  - CIC-IDS2017: `unique_dst_ports` is set to 1.
  - UNSW-NB15: `syn_count` and `ack_count` are 0, `rst_count` and `fin_count` come from `state`, `iat_max` and `iat_min` are 0, and `unique_dst_ports` is 1.
- **Transfer caveat:** a model trained on CIC or UNSW will not transfer reliably to PCAP-derived features, because the feature semantics differ. Treat those models as dataset benchmarks. For PCAP demos, use a model trained on the synthetic or PCAP-derived data.

## 6. Run with Docker

```bash
cp .env.example .env
docker compose up --build
```

| Service | URL / address |
|---|---|
| React dashboard | http://localhost:5173 |
| FastAPI Swagger | http://localhost:8000/docs |
| Health check | http://localhost:8000/api/health |
| PostgreSQL | host `localhost` (from the host) or `db` (from containers), port `5432`, DB `nids`, user `nids_user`, password from `POSTGRES_PASSWORD` in `.env` |

Postgres is published on `127.0.0.1` only. Services share the `nids_net` network, use health checks and `restart: unless-stopped`, and the database is persisted in the `pgdata` volume. `./data` is mounted at `/data`, so models you train on the host appear in the container.

Train inside the container if you prefer:
```bash
docker compose exec backend python -m app.detection.train --source synthetic --model both \
    --csv /data/datasets/synthetic_flows.csv --output-dir /data/models
curl -X POST localhost:8000/api/models/reload
```

Stop with `docker compose down`. Add `-v` to delete the database volume.

## 7. Local development (no Docker for the app)

```bash
# 1. PostgreSQL only
docker compose up -d db
#    (or SQLite for quick tests: export DATABASE_URL=sqlite:///./nids_dev.db)

# 2. Backend
cd backend && source ../.venv/bin/activate
export DATABASE_URL=postgresql+psycopg2://nids_user:change_me_nids@localhost:5432/nids
uvicorn app.main:app --reload --port 8000

# 3. Frontend (new terminal)
cd frontend && VITE_API_BASE_URL=http://localhost:8000 npm run dev

# 4. Tests (repo root; no network or external datasets needed)
pytest -v
pytest --cov=backend/app --cov-report=term-missing
```

## 8. API reference

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/analyze/pcap` | Upload and analyse a `.pcap` / `.pcapng` (201) |
| GET | `/api/alerts?page&page_size&severity&category&job_id` | Paginated alerts |
| GET | `/api/alerts/{id}` | Alert detail with explanations |
| GET | `/api/metrics/summary` | Dashboard statistics |
| GET | `/api/metrics/traffic?job_id` | Traffic timeline |
| GET | `/api/models/status` | Model availability and metrics |
| POST | `/api/models/reload` | Reload weights after training |
| GET | `/api/health` | Liveness (503 if the database is down) |
| POST | `/api/analyze/live` | Optional live capture (403 unless enabled) |

Errors always use `{"error": {"code": <int>, "message": "...", "details": ...}}`.
Uploads are validated by extension (400), size (413), magic bytes (415) and parse validity (422).

## 9. Optional live capture (isolated labs only)

Disabled by default. To enable it:
1. Set `LIVE_CAPTURE_ENABLED=true`, `LIVE_CAPTURE_INTERFACE=<iface>` and `LIVE_CAPTURE_ACK_ISOLATED_LAB=true` in `.env`.
2. Give the process packet-capture permission: uncomment `cap_add: [NET_RAW, NET_ADMIN]` (and host networking if needed) in the compose file, or on bare metal run `sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f .venv/bin/python)`.
3. Call `POST /api/analyze/live` with `{"interface":"eth0","duration_seconds":10,"max_packets":5000}`.

The interface must match the configured value. Duration and packet limits are enforced. Capture ends at the timeout or packet count, so nothing is left running.
The software cannot verify that a network is isolated. The acknowledgement flag is a safeguard, not enforcement.

## 10. Latency benchmark

```bash
python scripts/benchmark_latency.py --repeats 5
```
It reports parse, flow-extraction, rule-engine, ML and total per-flow latency for each scenario. Results are saved to `data/benchmark_latency.csv/json`.

## 11. Troubleshooting

| Symptom | Fix |
|---|---|
| `port 5173/8000/5432 already in use` | Stop the other process or change the port mapping in `docker-compose.yml` |
| Backend restarts, `Could not connect to the database` | Wait for the db health check; check `docker compose logs db` and that `.env` passwords match |
| Dashboard shows "Cannot reach the backend API" | Backend not healthy, or `VITE_API_BASE_URL` / `CORS_ORIGINS` mismatch. Rebuild the frontend after changing the URL |
| "ML: unavailable" after training | Run `POST /api/models/reload`; confirm `data/models/<ACTIVE_MODEL>/model.pth` exists; check `/api/models/status` for the reason |
| "feature schema does not match" | Retrain after any change to `FEATURE_NAMES` |
| Upload returns 415 | The file is not a real pcap/pcapng (renaming is not enough) |
| Upload returns 413 | Raise `MAX_UPLOAD_MB` in `.env` and restart the backend |
| `PermissionError` on live capture | Missing CAP_NET_RAW; see section 9 |
| Container cannot write `data/models` | The container user is UID 1000. Run `sudo chown -R 1000:1000 data` |
| PyTorch install is huge or slow | The `--extra-index-url` line selects the CPU wheel; keep it |
| `docker: permission denied` | `sudo usermod -aG docker $USER`, then log out and in |
| Slow builds on WSL2 | Keep the project in `~/`, not `/mnt/c` |
| Tests fail on import | Run from the repo root so `pytest.ini` applies; use the venv |

## 12. Five-step KTU demonstration

1. **Launch and verify health.** Run `docker compose up --build`. Open http://localhost:5173 and show the green health indicator. Show `/docs`, `/api/health` and the model badge (amber "ML: unavailable" before training).
2. **Generate traffic.** Run `python scripts/generate_sample_pcap.py --seed 42`. Open `syn_flood.pcap` and `arp_spoofing.pcap` in Wireshark or `tshark -r ... | head` to show the packets.
3. **Analyse captures.** Upload `benign_traffic.pcap` (no alerts), then each attack PCAP. Show the progress bar, the stats cards, the traffic and protocol charts, and the severity chart.
4. **Rules, then ML, with explanations.** Expand a SYN Flood alert and read the threshold and observed values. Train both models and reload them. Re-upload the same file and show `Attack` with a confidence and the occlusion attribution. Point out the "model sensitivity, not causation" note. Show the ARP alert as "Not applicable" for the model.
5. **Metrics and latency.** Show `data/models/model_comparison_table.csv`, `metrics.json` (confusion matrix, FPR) and `python scripts/benchmark_latency.py`. State plainly that the synthetic metrics are optimistic.

## 13. Viva preparation

**Why hybrid, not signatures or deep learning alone?**
- Rules are precise, explainable and need no training data, but they miss novel or low-and-slow behaviour and need manual tuning.
- Deep learning generalises over feature patterns but needs labelled data, can be fooled by distribution shift, and is hard to explain.
- Combined: rules give evidence and a safe default, and the model corroborates (severity is raised one level) or finds rule-less anomalies (`ML Anomaly`).
- The system keeps working with no model, which makes it fail-safe.

**Architecture decisions**
- Flow aggregation needs a shared feature schema, so one `FEATURE_NAMES` tuple serves the parser, dataset, training and inference. Mismatches raise errors.
- Uploads are validated three ways (extension, size, magic bytes) because filenames are attacker-controlled. Temporary files are always deleted.
- Analysis is synchronous for simplicity. A task queue (Celery/RQ) is the upgrade path.
- JSON columns store features and evidence so alert detail stays flexible.

**Cybersecurity**
- Port scan: many distinct probe-like targets from one source. SYN flood: many half-open flows to one IP:port, which distinguishes it from a scan.
- ARP spoofing: one IP claimed by multiple MACs, plus unsolicited replies. Legitimate failover (VRRP/HSRP) can cause false positives.
- UDP flood: high rate and volume on few ports. Many ports with low volume is a scan instead.
- Evasion limits: low-and-slow scans, distributed floods and encrypted payloads can slip past flow-level thresholds.

**ML**
- LSTM uses a window of recent flows from the same source, which captures behaviour over time. MLP is the per-flow baseline for comparison.
- Imbalance uses `pos_weight`. Leakage is prevented by fitting the scaler on the training split only.
- Metrics: recall matters for missed attacks, FPR for analyst fatigue, F1 balances precision and recall.
- Explainability: occlusion replaces one feature with its training mean and measures the probability drop. It shows local model sensitivity, not causation. Correlated features can share credit.

**Limitations to state honestly**
- Synthetic data is trivially separable, so high scores are not real-world performance.
- CIC and UNSW features are only partly compatible with PCAP-derived ones, and some are approximated.
- Thresholds are tuned on synthetic traffic.
- The LSTM windows for CSV training follow row order, not true per-host order.

## 14. Remaining hardening before any real deployment

Authentication and authorisation, TLS and a reverse proxy, rate limiting, an asynchronous job queue, Alembic migrations, secrets management (not `.env`), a static frontend build instead of the Vite dev server, pickle-safe model storage (signed artifacts), log shipping and monitoring, retention policies for stored flows, and validation against real labelled traffic.

## 15. Limitations

Flows end only at capture end, with no idle timeout. IPv6 handling is basic. TCP-only flag features. The code was generated and has not been run end to end, so run the test suite first.
