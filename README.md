# 🛡️ NetShield

A self-hosted network intrusion detection system with an analyst dashboard.
Suricata detects, FastAPI + PostgreSQL store, React shows. One command to run.

<!-- ![Dashboard](docs/screenshots/dashboard.png) -->

## Features

- **Detection:** 25 custom Suricata rules (scans, brute force, floods, SQLi, XSS, traversal, risky ports, C2 ports, long DNS)
- **Triage:** New → Investigating → Resolved / False Positive, with notes and status history
- **Search & filter:** by IP, signature, severity, status and date range
- **Reporting:** per-alert PDF and CSV export
- **Dashboard:** severity stats, 24h/7d trend, top IPs, ports, protocols, daily summary, browser notifications
- **PCAP Analyzer:** upload a capture for protocol, endpoint and port summaries, heuristics and a filterable packet table
- **Enrichment:** optional VirusTotal IP reputation

## Architecture

```
traffic ─► Suricata ─► eve.json ─► FastAPI backend ─► PostgreSQL
                                        ▲
                         React dashboard (nginx, proxies /api)
```

## Quick start

Requires Docker.

```bash
cp .env.example .env     # PowerShell: copy .env.example .env
```

Set in `.env`:
- `SECRET_KEY`: 32+ random characters (`openssl rand -hex 32`, or `python -c "import secrets; print(secrets.token_hex(32))"`)
- `POSTGRES_PASSWORD`: any strong password

```bash
docker compose up -d --build
docker compose exec backend python -m scripts.create_admin
```

Open http://localhost:8080 and sign in.

## Generate test alerts

```bash
docker compose exec sensor nmap -sS -p 1-200 backend
docker compose exec sensor curl "http://backend:8000/?id=1'+OR+'1'='1"
docker compose exec sensor curl --path-as-is "http://backend:8000/../../etc/passwd"
```

A `404` reply is expected; Suricata flags the request itself. No alerts? Run `docker compose logs sensor backend`.

## Configuration

| Variable | Required | Purpose |
|---|---|---|
| `SECRET_KEY` | Yes | JWT signing key |
| `POSTGRES_PASSWORD` | Yes | Database password |
| `VIRUSTOTAL_API_KEY` | No | Enables IP reputation |
| `APP_TIMEZONE` | No | Daily summary timezone (default `Asia/Kolkata`) |
| `NETWORK_INTERFACE` | No | Sensor interface (default `eth0`) |

## Security

- No default users; bcrypt passwords and short-lived JWTs
- Login rate limiting and strict `SECRET_KEY` validation
- Database not exposed; dashboard bound to `127.0.0.1`
- PCAP uploads limited to 10 MB / 100,000 packets and visible only to the uploader

## Tech stack

Suricata · Python, FastAPI, SQLAlchemy, Scapy, ReportLab · PostgreSQL · React, TypeScript, Vite, Recharts · Docker Compose, nginx

## Tests

```bash
cd backend && pip install -r requirements-dev.txt && python -m pytest ../tests
```

## Limitations

- On Docker Desktop the sensor sees only its own container's traffic; real networks need a SPAN port or a Linux host
- IDS only (no blocking)
- PCAP reports are kept in memory (last 20) and lost on restart
- PCAP heuristics are indicators for review, not verdicts

## Next steps

Replay PCAPs through Suricata · Emerging Threats feed · MITRE ATT&CK tagging · email/webhook alerts · Alembic migrations

*For learning and demonstration. Only test networks you own or have permission to test.*
