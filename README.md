# ML-Based Network Intrusion Detection System

An end-to-end network intrusion detection system (IDS). It trains and compares **10 classical ML and deep learning models** on the CICIDS2017 dataset, then deploys the best one (XGBoost, **98.84% F1, 0.9999 ROC-AUC, 0.32% false-positive rate**) as a **live packet-sniffing detector**. The detector runs inside an isolated Docker attack testbed, **auto-blocks malicious source IPs with `iptables`**, and logs every block with a full evidence snapshot to MongoDB. A React dashboard puts each block in front of a human for review.

```
 Kali attacker ──► victim (nginx + sshd) ◄── benign traffic
                        │  (shared network namespace)
                ┌───────┴────────┐
                ▼                ▼
        IDS (Scapy sniffer   FastAPI backend ◄── React dashboard
         → XGBoost model      (review / unblock /     (overview, monitoring,
         → iptables block)     simulate attacks)       review queue, simulate)
                │                ▲
                └──► MongoDB ────┘
```

---

## Table of Contents

- [Highlights](#highlights)
- [Results](#results)
- [Dataset & Preprocessing](#dataset--preprocessing)
- [Models](#models)
- [Live IDS Pipeline](#live-ids-pipeline)
- [Docker Attack Testbed](#docker-attack-testbed)
- [Backend API](#backend-api)
- [Dashboard](#dashboard)
- [Security & Safety Design](#security--safety-design)
- [Testing](#testing)
- [Getting Started](#getting-started)
- [Project Structure](#project-structure)
- [Tech Stack](#tech-stack)
- [Known Limitations & Future Work](#known-limitations--future-work)
- [License](#license)

---

## Highlights

| | |
|---|---|
| **Best model** | XGBoost (class-weighted): **98.84% F1**, **98.43% precision**, **99.25% recall**, **0.9999 ROC-AUC**, **0.32% FPR** |
| **Models compared** | 10 variants: Random Forest, XGBoost, SVM, and feed-forward NN (each with class weighting vs. SMOTE), plus Isolation Forest and an Autoencoder for unsupervised anomaly detection |
| **Training data** | 2.83M raw CICIDS2017 flows, cleaned to **1.997M unique flows** (14 attack types → binary benign/attack) |
| **Evaluation** | Held-out, stratified, untouched test set of **399,451 flows** at the real-world ~5:1 benign:attack ratio |
| **Live detection** | Scapy capture → 5-tuple flow aggregation → 20-feature vector → XGBoost scoring → automatic `iptables` DROP |
| **Hybrid detection** | ML per-flow classifier **plus** a rule-based cross-flow port-scan heuristic (≥20 distinct ports in 5s) |
| **Human oversight** | Every auto-block is stored with confidence and feature values, and can be reviewed and reversed from the dashboard |
| **Testbed** | 5-container Docker Compose lab: Kali attacker (nmap, hping3, hydra), a vulnerable victim, benign traffic, the IDS, and the API |
| **Tests** | 33 pytest unit tests. iptables and MongoDB are dependency-injected, so the tests need no root and no database |
| **Codebase** | ~2,500 lines of Python + TypeScript across research, IDS, backend, and frontend |

---

## Results

All models were evaluated on the **same untouched test set** (399,451 flows, 16.78% attacks). The SMOTE and scaling transforms were fit on training data only, so nothing from the test set leaked into training.

| Rank | Model | Balancing | Precision | Recall | F1 | ROC-AUC | False Positive Rate |
|---:|---|---|---:|---:|---:|---:|---:|
| 1 | **XGBoost** | class weights | **98.43%** | 99.25% | **98.84%** | 0.9999 | **0.32%** |
| 2 | Random Forest | class weights | 98.40% | 99.16% | 98.78% | 0.9999 | 0.32% |
| 3 | XGBoost | SMOTE | 98.28% | **99.29%** | 98.78% | **0.9999** | 0.35% |
| 4 | Random Forest | SMOTE | 98.27% | 99.18% | 98.72% | 0.9999 | 0.35% |
| 5 | Feed-forward NN | SMOTE | 95.60% | 97.92% | 96.75% | 0.9992 | 0.91% |
| 6 | Feed-forward NN | class weights | 95.00% | 97.93% | 96.44% | 0.9991 | 1.04% |
| 7 | SVM (RBF) | SMOTE | 73.66% | 95.38% | 83.12% | 0.9890 | 6.88% |
| 8 | SVM (RBF) | class weights | 73.51% | 95.48% | 83.07% | 0.9901 | 6.94% |
| 9 | Autoencoder *(unsupervised)* | benign-only | 70.56% | 59.70% | 64.68% | 0.9117 | 5.03% |
| 10 | Isolation Forest *(unsupervised)* | benign-only | 56.42% | 59.08% | 57.72% | 0.8960 | 9.21% |

Raw numbers are in [research/models/classical_comparison.csv](research/models/classical_comparison.csv).

### Takeaways

- **Tree ensembles win on tabular flow features.** XGBoost and Random Forest both pass 98.7% F1 and keep false positives at about 1 in 300 benign flows. On the test set, XGBoost's 0.32% FPR comes to roughly 1,060 false alarms out of ~332K benign flows, with recall missing only ~500 of ~67K attacks.
- **Class weighting slightly beat SMOTE** for every supervised model family except the neural network. It also trains on 1.6M rows instead of 2.66M, so class weighting was chosen for deployment.
- **XGBoost was chosen over Random Forest** for its marginally higher F1 and a much smaller model file (~0.6 MB vs ~18 MB), which keeps the IDS container lean.
- **The feed-forward NN came close (96–97% F1)** with only two hidden layers (64→32) and 15 epochs. Its ~3× higher FPR is the deciding gap.
- **SVM struggled with precision** (~74%). It had to be trained on a 50K-row subsample because kernel SVM scales quadratically, and its 6.9% FPR would make it unusable for auto-blocking.
- **Unsupervised anomaly detectors** (Isolation Forest, Autoencoder) were trained on benign traffic only, so they can in principle flag novel attacks. They still trail supervised models by 30–40 F1 points here, which shows the value of labeled attack data for known attack classes.

---

## Dataset & Preprocessing

**Source:** [CICIDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) (Canadian Institute for Cybersecurity), downloaded via the Kaggle API (`chethuhn/network-intrusion-dataset`) with [research/download_dataset.py](research/download_dataset.py). The 8 CSVs cover a full work week of captured traffic (Monday–Friday).

### Raw class distribution (2,830,743 flows, 79 columns)

| Label | Count | Label | Count |
|---|---:|---|---:|
| BENIGN | 2,273,097 | SSH-Patator | 5,897 |
| DoS Hulk | 231,073 | DoS slowloris | 5,796 |
| PortScan | 158,930 | DoS Slowhttptest | 5,499 |
| DDoS | 128,027 | Bot | 1,966 |
| DoS GoldenEye | 10,293 | Web Attack – Brute Force | 1,507 |
| FTP-Patator | 7,938 | Web Attack – XSS | 652 |
| | | Infiltration | 36 |
| | | Web Attack – SQL Injection | 21 |
| | | Heartbleed | 11 |

### Pipeline ([research/eda_and_preprocessing.ipynb](research/eda_and_preprocessing.ipynb))

1. **Merge** the 8 CSVs and strip whitespace from headers → 2,830,743 rows.
2. **Feature selection:** reduce 79 CICFlowMeter columns to a **20-feature shared contract** ([ids/features.py](ids/features.py)). Each feature exists in the dataset *and* can be computed cheaply from live packets. This one module is the single source of truth imported by both training and the live IDS, so train/serve skew is impossible by construction.
3. **Clean:** convert ±inf to NaN (2,867 rows in the rate columns), drop missing rows, and drop **833,433 exact duplicates** (~29% of the data). Drop 12 rows with physically impossible negative durations or rates.
   → **1,997,255 clean flows.**
4. **Binary labels:** collapse all 14 attack types into `attack = 1`: **1,662,025 benign vs. 335,230 attack (4.96 : 1 imbalance).**
5. **Stratified 80/20 split *before* any resampling:** 1,597,804 train / 399,451 test, both at 16.78% attacks.
6. **SMOTE on the training split only:** 268,184 → 1,329,620 attack rows (balanced 2,659,240-row training set). The test set is never resampled.
7. **Standard scaling** for the distance- and gradient-based models (SVM, NN). Separate scalers are fit on the weighted and SMOTE training sets. The Autoencoder gets its own scaler fit on **benign-only** rows so "normal" isn't skewed by attack statistics.

### The 20 features

`flow_duration`, `total_fwd_packets`, `total_bwd_packets`, `total_fwd_bytes`, `total_bwd_bytes`, `fwd_packet_length_mean`, `bwd_packet_length_mean`, `flow_bytes_per_sec`, `flow_packets_per_sec`, `flow_iat_mean`, `flow_iat_std`, `fwd_iat_mean`, `bwd_iat_mean`, `syn_flag_count`, `ack_flag_count`, `fin_flag_count`, `rst_flag_count`, `psh_flag_count`, `down_up_ratio`, `avg_packet_size`

---

## Models

Training scripts: [research/train_classical.py](research/train_classical.py) and [research/train_deep.py](research/train_deep.py).

| Model | Configuration | Training data |
|---|---|---|
| Random Forest | 150 trees, max depth 15 | 400K stratified subsample |
| XGBoost | 150 trees, max depth 8, `scale_pos_weight` = benign/attack ratio when weighted | 400K stratified subsample |
| SVM | RBF kernel, probability outputs | 50K stratified subsample (scaled) |
| Isolation Forest | 150 trees | 400K benign-only rows |
| Feed-forward NN | Dense 64 → 32 → 1 (sigmoid), Adam, BCE loss, 15 epochs, batch 2048 | full scaled training set |
| Autoencoder | 20 → 16 → 8 → 16 → 20, MSE loss, 15 epochs; anomaly threshold = 95th percentile of *training* reconstruction error (never tuned on test data) | 1.33M benign-only rows |

Every supervised model is trained **twice**: once with class weighting on the imbalanced set and once on the SMOTE-balanced set. This makes the balancing strategy an empirical comparison rather than an assumption.

**Memory-conscious engineering:** an earlier version held all fitted models in memory at once and exhausted 16 GB of RAM. The current version casts features to `float32`, bounds worker processes, subsamples tree training sets, and trains → evaluates → saves → frees each model before starting the next. A `--only` flag lets individual variants be retrained without redoing the rest.

---

## Live IDS Pipeline

Code lives in [ids/](ids/). Entry point: `python -m ids.run`.

```
packets ──► Sniffer ──► FlowAccumulator ──► Detector ──► Mitigator ──► iptables DROP
            (Scapy)     (per 5-tuple)       (XGBoost)    + MongoDB evidence record
               │
               └──► port-scan heuristic ──────────────────► Mitigator
```

### Sniffer ([ids/sniffer.py](ids/sniffer.py))
- Captures packets with Scapy and groups TCP/UDP packets into **bidirectional flows** keyed by 5-tuple (src/dst IP, src/dst port, protocol). The direction is normalized so replies join the initiator's flow.
- A flow is emitted for scoring when it **closes** (TCP FIN/RST) or goes **idle for 30s**. A background sweep thread checks every 5s, because SYN floods and scans never send a graceful FIN.
- **Cross-flow port-scan heuristic:** tracks distinct destination ports per source IP in a rolling 5-second window and flags a source at **≥20 ports**. This catches scans whose individual connections each look like ordinary short-lived traffic, which a single-flow classifier can't see. Each scanner triggers only once.
- Thread-safe (a lock guards the flow table), and callbacks run outside the lock.

### Feature extraction ([ids/features.py](ids/features.py))
`FlowAccumulator` incrementally tracks packet sizes, timestamps, and TCP flag counts per direction, then produces the same 20-feature vector, in the same order, that the model was trained on.

### Detector ([ids/detector.py](ids/detector.py))
Loads the exported `xgboost_weighted.joblib` once at startup and scores each flow (threshold 0.5). It returns a `DetectionResult` holding the confidence, every feature value, and a timestamp, which is enough evidence for a human to audit the decision later.

### Mitigator ([ids/mitigator.py](ids/mitigator.py))
- On detection, immediately inserts an `iptables -I INPUT -s <ip> -j DROP` rule. The rule is **idempotent**: an `iptables -C` check first keeps repeat detections from growing the rule table without bound.
- Writes a MongoDB review record: blocked IP, detection type (`ml_model` or `port_scan_heuristic`), flow 5-tuple, confidence, the full feature snapshot, a UTC timestamp, and the review status.
- **Unblock** removes the rule and marks the record reviewed. If `iptables -D` fails, the record is *not* marked unblocked, so the database never claims traffic is flowing when it's still being dropped.

---

## Docker Attack Testbed

[docker/docker-compose.yml](docker/docker-compose.yml) brings up an isolated 5-container lab on a private bridge network:

| Service | Image | Role |
|---|---|---|
| `victim` | Ubuntu 24.04 + nginx + OpenSSH | Deliberately vulnerable target (weak SSH password for the brute-force demo) |
| `attacker` | Kali Linux + nmap, hping3, hydra | Runs whitelisted attack scripts on demand via a small internal trigger server |
| `benign-traffic` | curl | Sends a steady stream of normal HTTP requests so the IDS must tell real traffic apart from attacks |
| `ids` | Python 3.12 + Scapy + XGBoost | The live detector, with `NET_ADMIN` capability |
| `backend` | Python 3.12 + FastAPI | REST API for the dashboard |

**Key networking decision:** the `ids` and `backend` containers run with `network_mode: service:victim`. A Docker bridge delivers each packet only to its intended recipient, like a switch, so a container that merely sits on the same network would never see attacker↔victim traffic. Sharing the victim's network namespace lets the IDS see everything the victim's interface sees, and its `iptables` rules act on the victim's real traffic.

### Attack scenarios ([docker/attack_scripts/](docker/attack_scripts/))

| Attack | Tool | What it does | Detection path |
|---|---|---|---|
| Port scan | `nmap -sS -T4 -p 1-1000` | SYN scan of 1,000 ports | Port-scan heuristic |
| SYN flood | `hping3 -S --flood` (15s) | Uncapped SYN flood on port 80 | *Stress test of capture throughput (see limitations)* |
| DoS flood | `hping3 -S -k -i u2000 -c 2000` | Throttled single-flow SYN flood (~500 pps) | ML model |
| SSH brute force | `hydra` with a wordlist | Repeated SSH login attempts until success | ML model |

---

## Backend API

FastAPI service in [backend/app.py](backend/app.py), on port 8000.

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/detections?blocked=true\|false` | List detections, newest first (max 200) |
| `GET` | `/api/detections/{id}` | Single detection record with full evidence |
| `POST` | `/api/detections/{id}/unblock` | Lift the `iptables` block and mark it reviewed (409 if the unblock fails) |
| `GET` | `/api/stats` | Total, currently blocked, and reviewed counts |
| `POST` | `/api/simulate/{attack}` | Trigger a whitelisted attack in the testbed (`port_scan`, `syn_flood`, `dos_flood`, `brute_force`) |

Interactive docs are available at `http://localhost:8000/docs` once the stack is running.

---

## Dashboard

React 19 + TypeScript + Vite + Tailwind CSS 4, in [frontend/](frontend/). It polls the API every 3 seconds and highlights newly arrived detections.

| Page | Purpose |
|---|---|
| **Overview** | Stat strip (total, blocked, reviewed) and a detection-volume chart |
| **Monitoring** | Every flow the model or heuristic flagged, newest first, with confidence and feature details |
| **Review queue** | Auto-blocked IPs awaiting a human decision, with one-click unblock |
| **Simulate** | Launch a real attack in the isolated testbed from the browser and watch it get detected and blocked |

---

## Security & Safety Design

This project runs real attacks and modifies firewall rules, so several safeguards are built in:

- **Self-block protection.** During development, MongoDB Atlas paused mid-session. The victim's own retry traffic to the database was confidently classified as an attack, and the IDS blocked the very host it was protecting. The mitigator now detects the protected host's own IP and **never blocks it**. It still records the event (`self_block_skipped: true`) for visibility.
- **Input validation before privileged commands.** Every source IP is parsed with `ipaddress.ip_address()` before it reaches an `iptables` call. Arguments are passed as a list, never through a shell.
- **Model path confinement.** The detector refuses to `joblib.load` any path that resolves outside `research/models/`. This is defense in depth against a future config change turning model loading into arbitrary-file deserialization.
- **No Docker socket exposure.** The dashboard triggers attacks through a minimal HTTP trigger server in the attacker container. It does not mount the Docker socket, which would give a browser-reachable API host-level control. The backend and the trigger server each whitelist the four attack names independently.
- **Firewall changes are confined to containers.** `iptables` is only ever exercised inside the testbed's network namespace, never on the host. [docker/verify_mitigator.py](docker/verify_mitigator.py) checks the block → MongoDB record → unblock cycle end to end against real `iptables` inside a dedicated container, using an RFC 5737 TEST-NET address.
- **Secrets stay out of images.** Credentials come from `.env` through `env_file` and are never baked into an image.

---

## Testing

```bash
pytest -q
# 33 passed
```

| Test file | Tests | Covers |
|---|---:|---|
| [tests/test_features.py](tests/test_features.py) | 6 | Feature-vector shape and order, flow statistics, CICIDS column mapping |
| [tests/test_detector.py](tests/test_detector.py) | 5 | Scoring, thresholding, model-path confinement |
| [tests/test_sniffer.py](tests/test_sniffer.py) | 11 | Bidirectional flow grouping, FIN/RST close, idle timeout, port-scan heuristic and its rolling window |
| [tests/test_mitigator.py](tests/test_mitigator.py) | 11 | Block/unblock, idempotent rules, failed-unblock handling, IP validation, self-block protection |

`iptables` and the MongoDB collection are **dependency-injected**, so the whole suite runs in under a second without root privileges or a database.

---

## Getting Started

### Prerequisites
- Python 3.11+
- Docker + Docker Compose
- Node.js 20+ (for the dashboard)
- A MongoDB connection string (MongoDB Atlas free tier works)
- A Kaggle account and API token (only needed to retrain the models)

### 1. Install and configure

```bash
git clone <repo-url> && cd ids-project
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

cp .env.example .env
# then fill in:
#   KAGGLE_USERNAME=...
#   KAGGLE_API_TOKEN=...
#   MONGO_DB_URI=mongodb+srv://...
```

### 2. (Optional) Reproduce the research

```bash
python research/download_dataset.py                 # ~850 MB of CSVs into research/data/raw/
jupyter lab research/eda_and_preprocessing.ipynb    # run all cells → research/data/processed/
python -m research.train_classical                  # RF, XGBoost, SVM, Isolation Forest
python -m research.train_deep                       # FFNN + Autoencoder
# results → research/models/classical_comparison.csv
```

Retrain individual variants with `python -m research.train_classical --only xgboost_weighted`.

### 3. Run the testbed

```bash
cd docker
docker compose up --build
```

The API comes up at `http://localhost:8000`. Then start the dashboard:

```bash
cd frontend
npm install
npm run dev        # http://localhost:5173, proxies /api → :8000
```

Open the **Simulate** page and launch an attack, then watch it appear in **Monitoring** and the **Review queue**. Attacks can also be run manually:

```bash
docker compose exec attacker bash /attack_scripts/port_scan.sh
```

---

## Project Structure

```
ids-project/
├── research/
│   ├── download_dataset.py          # Kaggle download of CICIDS2017
│   ├── eda_and_preprocessing.ipynb  # EDA, cleaning, split, SMOTE, scaling
│   ├── train_classical.py           # RF / XGBoost / SVM / Isolation Forest
│   ├── train_deep.py                # Feed-forward NN / Autoencoder
│   └── models/                      # Trained models + comparison CSV
├── ids/
│   ├── features.py                  # Shared 20-feature contract (train ↔ live)
│   ├── sniffer.py                   # Scapy capture, flow tracking, scan heuristic
│   ├── detector.py                  # XGBoost scoring
│   ├── mitigator.py                 # iptables blocking + MongoDB review records
│   └── run.py                       # Wires sniffer → detector → mitigator
├── backend/
│   └── app.py                       # FastAPI review / unblock / simulate API
├── frontend/                        # React + TypeScript + Vite + Tailwind dashboard
├── docker/
│   ├── docker-compose.yml           # 5-service attack testbed
│   ├── *.Dockerfile                 # victim, attacker, ids, backend, mitigator-test
│   ├── attack_scripts/              # nmap / hping3 / hydra scenarios
│   ├── attacker_trigger_server.py   # Whitelisted attack trigger endpoint
│   └── verify_mitigator.py          # Real-iptables end-to-end check
└── tests/                           # 33 pytest unit tests
```

---

## Tech Stack

| Area | Technologies |
|---|---|
| **ML / Data** | scikit-learn, XGBoost, TensorFlow/Keras, imbalanced-learn (SMOTE), pandas, NumPy, PyArrow/Parquet, Jupyter, Matplotlib |
| **Networking** | Scapy, iptables, Docker bridge networking, shared network namespaces |
| **Backend** | FastAPI, Uvicorn, Pydantic, PyMongo, MongoDB Atlas |
| **Frontend** | React 19, TypeScript, Vite, Tailwind CSS 4 |
| **Infra / Security tooling** | Docker, Docker Compose, Kali Linux, nmap, hping3, hydra |
| **Quality** | pytest, pytest-mock, Ruff, oxlint |

---

## Known Limitations & Future Work

- **Sim-to-real gap.** The model is trained on CICIDS2017 flows generated by CICFlowMeter, while the live IDS computes features itself with Scapy. The shared feature contract keeps definitions aligned, but small differences in flow-boundary and timing semantics remain. Live accuracy is therefore checked qualitatively in the testbed, not measured with the benchmark numbers above.
- **Capture throughput.** An uncapped `hping3 --flood` (~5M packets in 15s) overwhelms Python/Scapy's capture buffer before flows can be scored. A production version would need kernel-level capture (eBPF/XDP, AF_PACKET with PF_RING) or rate-based pre-filtering.
- **Spoofed source IPs.** IP validation catches malformed input but can't detect a well-formed forged source address. That requires ingress filtering at the network edge.
- **Binary classification only.** Attacks are detected but not labeled by type. Multi-class classification is a natural extension.
- **Polling, not push.** The dashboard polls every 3s. WebSockets or server-sent events would give instant updates.
- **Planned:** LLM-generated explanations for each block (the `llm_reasoning` field is already reserved in the record schema), automatic unblock expiry, and evaluation on CSE-CIC-IDS2018 to test generalization across datasets.

---

## License

[MIT](LICENSE) © 2026 Shaurya Pandey
