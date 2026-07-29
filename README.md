# IDS Project

ML-based network intrusion detection system: trains and compares classical ML and deep learning models on CICIDS2017/2018 traffic, then runs a live detector against a Docker-based attack testbed that auto-blocks malicious sources via `iptables` and surfaces every block in a review dashboard for human oversight.

> Work in progress — architecture, setup instructions, model comparison results, and a demo will be filled in as each part is built.

## Layout

- `research/` — dataset prep and model training/comparison (classical ML + deep learning)
- `ids/` — live capture, flow feature extraction, detection, and mitigation
- `backend/` — FastAPI service exposing detections/reviews over REST + WebSocket
- `frontend/` — React/Vite/Tailwind dashboard (live view + review/unblock queue)
- `docker/` — Compose testbed (attacker, victim, benign traffic, IDS, MongoDB)
- `tests/` — pytest suite
