# 🛡️ NetShield — AI-Powered Network Intrusion Detection System

A production-grade, open-source NIDS combining **Suricata + Zeek + tshark** with **ML anomaly detection** and a **React dashboard**. Runs anywhere Docker runs — including **Windows with Docker Desktop**.

---

## 🚀 Quick Start (5 minutes)

### Prerequisites
- Docker Desktop (Windows/macOS) or Docker Engine (Linux)
- 8 GB RAM minimum, 16 GB recommended
- 10 GB free disk space

### 1. Download and configure

```bash
# Extract the project
cd net-shield

# Configure environment
copy .env.example .env      # Windows
cp .env.example .env        # Linux/macOS

# Edit .env — set your passwords
# NETWORK_INTERFACE=eth0 is correct for Windows Docker Desktop
```

### 2. Start everything

```bash
docker compose up -d --build
```

First build: 15–25 minutes (downloads Kali Linux + builds all containers).
After that: `docker compose up -d` takes 30 seconds.

### 3. Open dashboard

```
http://localhost
Login: admin / admin123
```

### 4. Generate test traffic (trigger real alerts)

```bash
# Windows PowerShell / any terminal:
docker exec nids-sensor nmap -sT nids-backend
docker exec nids-sensor nmap -sS -p 1-1000 nids-postgres
docker exec nids-sensor curl "http://nids-backend:8000/?q=1+UNION+SELECT+1--"
```

Suricata detects these as real attacks and fires alerts to the dashboard.

### 5. Train ML models

```bash
docker exec nids-ml python training/train.py
```

Downloads NSL-KDD dataset and trains Isolation Forest + XGBoost + LSTM.

---

## 🏗️ Architecture

```
Windows browser → http://localhost → Nginx
                                        ├── /        → React dashboard
                                        ├── /api/*   → FastAPI backend
                                        └── /api/events/ws → WebSocket live feed

nids-sensor (Kali Linux)          shared volumes         pipeline
├── Suricata  ──→ /var/log/suricata/eve.json ──────────→ consumer.py
├── Zeek      ──→ /opt/zeek/logs/           ──────────→ (normalizer, enricher)
└── tshark    ──→ /captures/*.pcap          ──────────→ (flow tracker)
                                                           │
                                                     Redis streams
                                                           │
                                              ┌────────────┴─────────────┐
                                         ml_engine                   backend API
                                    (Isolation Forest,            (FastAPI + WebSocket
                                     XGBoost, LSTM)                + Docker SDK scan)
                                                           │
                                                      PostgreSQL
```

### Key design decisions

| Decision | Why |
|---|---|
| One unified `nids-sensor` container | Works on Windows Docker Desktop (no `network_mode: host` needed) |
| Docker SDK for on-demand scans | CyberCare pattern — backend execs nmap into sensor container |
| Redis streams for events | Fast pub/sub for WebSocket live feed, durable stream for ML |
| TimescaleDB-ready schema | Postgres with time-series indexes for high-volume alert data |
| Unsupervised ML (Isolation Forest) | No labelled training data needed — learns your baseline traffic |

---

## 🪟 Windows-specific notes

### What traffic is captured?

On Windows, Docker containers use a virtual bridge network. The `nids-sensor` container captures **container-to-container traffic** on the Docker bridge (eth0 inside the container).

**Three options for real traffic:**

| Option | How | Effort |
|---|---|---|
| **A — Simulate traffic** (default) | Generate traffic with nmap/curl inside the sensor container | Zero |
| **B — PCAP replay** | Capture on Windows with Wireshark, upload via Forensics page or `tcpreplay` | Low |
| **C — Mirror interface** | Use Windows `pktmon` to pipe real traffic to sensor | Medium |

For development and testing, **Option A** works perfectly.

---

## 📁 Project structure

```
net-shield/
├── sensor/
│   └── nids-sensor/       ← Kali Linux: Suricata + Zeek + tshark + nmap
│       ├── Dockerfile
│       ├── entrypoint.sh  ← starts all 3 sensors
│       ├── suricata.yaml
│       └── local.zeek
├── pipeline/
│   ├── consumer.py        ← tails log files, publishes to Redis
│   ├── normalizer.py      ← Suricata EVE + Zeek → NetworkEvent schema
│   ├── enricher.py        ← GeoIP enrichment
│   ├── flow_tracker.py    ← per-flow state for LSTM features
│   └── schemas.py         ← canonical NetworkEvent Pydantic model
├── ml_engine/
│   ├── detector.py        ← subscribes Redis, scores events
│   ├── model_loader.py    ← loads trained model files
│   └── training/
│       ├── train.py       ← trains all 3 models on NSL-KDD
│       ├── lstm_model.py
│       └── xgboost_classifier.py
├── backend/
│   ├── main.py            ← FastAPI app
│   ├── sensor_client.py   ← Docker SDK: exec into nids-sensor
│   ├── api/
│   │   ├── alerts.py      ← CRUD + filtering
│   │   ├── events.py      ← WebSocket live feed
│   │   ├── scan.py        ← on-demand nmap via Docker SDK
│   │   ├── auth.py        ← JWT login
│   │   └── pcap_upload.py ← PCAP forensics
│   └── models.py          ← SQLAlchemy ORM
├── frontend/
│   └── src/
│       ├── pages/
│       │   ├── Dashboard.tsx    ← live feed + stats charts
│       │   ├── Alerts.tsx       ← filterable list + detail + scan
│       │   ├── Forensics.tsx    ← PCAP upload + replay guide
│       │   ├── Scan.tsx         ← on-demand port scanner
│       │   └── Settings.tsx     ← sensor health + commands
│       └── hooks/
│           └── useLiveEvents.ts ← WebSocket hook
├── infra/
│   ├── nginx/nginx.conf   ← reverse proxy + WS upgrade
│   └── postgres/init.sql  ← schema + default admin user
├── docker-compose.yml     ← Windows-compatible (no network_mode: host)
├── .env                   ← your config (copy from .env.example)
└── Makefile               ← shortcuts (make up, make traffic, make train)
```

---

## 🔌 API Reference

| Endpoint | Method | Description |
|---|---|---|
| `/api/auth/token` | POST | Login → JWT token |
| `/api/alerts` | GET | List alerts (filter by severity, source, IP, time) |
| `/api/alerts/stats` | GET | Counts by severity/source/type |
| `/api/alerts/{id}` | PATCH | Acknowledge + add notes |
| `/api/alerts/{id}/scan` | POST | On-demand nmap scan of alert's src IP |
| `/api/scan/ip` | POST | Direct IP scan (admin only) |
| `/api/scan/sensor-health` | GET | Sensor container status |
| `/api/events/ws` | WS | Live event stream |
| `/api/pcap/upload` | POST | Upload PCAP for analysis |
| `/docs` | GET | Swagger UI |

---

## 🤖 ML Models

All three models work out-of-the-box without training (untrained defaults). Train for better results:

```bash
docker exec nids-ml python training/train.py
```

| Model | Algorithm | Purpose |
|---|---|---|
| Isolation Forest | Unsupervised anomaly detection | Detects events that differ from baseline traffic |
| XGBoost | Supervised binary classification | Reduces Suricata false positives |
| LSTM Autoencoder | Deep learning sequence model | Detects anomalous flow sequences |

Trained on **NSL-KDD** dataset (automatically downloaded). Replace with your own traffic captures for production tuning.

---

## 🚢 Deploying to a server

```bash
# On any Linux VPS (Ubuntu 22.04 recommended):
git clone / scp your project
cd net-shield
cp .env.example .env
# Edit .env:
#   NETWORK_INTERFACE=eth0 (or your real interface — check: ip a)
#   POSTGRES_PASSWORD=strong_password
#   SECRET_KEY=random_64_char_string
docker compose up -d --build

# For real traffic capture on Linux, use your actual interface:
# NETWORK_INTERFACE=ens3  (or eth0, enp3s0 — depends on the VPS)
```

For HTTPS, add Certbot + update nginx.conf.

---

## 📝 Changelog

- **Phase 1**: Sensor layer + Pipeline + ML Engine + Backend API + React Dashboard
- Windows-native via unified nids-sensor container (Kali Linux)
- On-demand scanning via Docker SDK (CyberCare pattern)
- Real-time WebSocket alert feed
