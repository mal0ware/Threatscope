# ThreatScope

[![CI](https://github.com/mal0ware/Threatscope/actions/workflows/ci.yml/badge.svg)](https://github.com/mal0ware/Threatscope/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![TypeScript](https://img.shields.io/badge/TypeScript-strict-3178c6.svg)](https://www.typescriptlang.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Status:** v0.1.0. A working single-node mini-SIEM (ingestion, detection, dashboard, optional JWT auth, per-IP rate limiting) with 191 passing tests. It is built for local use and is not yet hardened for multi-node or internet-facing deployment.

ThreatScope is a real-time threat intelligence platform. It ingests system logs, runs ML-based anomaly detection and deterministic rules over them, and pushes security events to a live dashboard over WebSocket.

It is meant for setups that need more than raw log files but can't justify enterprise SIEM pricing. Everything runs offline, with no external services or API keys required.

State of this repo (2026-12-24): version 0.1.0 is tagged and `main` has fixes since. CI is green on `main`. It is a single-node, single-user tool; the open issues list what is missing.

## Screenshots

Captured from a live run in demo mode (`make demo`) with real log lines tailed in. The alerts shown were raised by the rule engine and DNS classifier during the run, not seeded.

![Dashboard overview: stats cards, threat timeline, event heatmap, and network map](docs/screenshots/dashboard-overview.png)

![Live event feed streaming tailed dnsmasq and auth.log events over WebSocket](docs/screenshots/live-event-feed.png)

![Active alerts (SSH brute force, DNS tunneling, DGA) with top source IPs](docs/screenshots/alerts-top-sources.png)

## Table of contents

- [Architecture](#architecture)
- [Detection capabilities](#detection-capabilities)
- [Evaluation](#evaluation)
- [Tech stack](#tech-stack)
- [Quick start](#quick-start)
- [Usage](#usage)
- [API reference](#api-reference)
- [Testing](#testing)
- [Security posture](#security-posture)
- [Project structure](#project-structure)
- [Desktop app](#desktop-app)
- [CI/CD](#cicd)
- [License](#license)

## Architecture

```
                        ┌──────────────────────────┐
                        │       Data Sources        │
                        │ auth.log syslog dnsmasq   │
                        └────────────┬─────────────┘
                                     │
                    ┌────────────────▼────────────────┐
                    │       Log Collection Agent       │
                    │  Watchdog file tailer with       │
                    │  inode-aware rotation handling,  │
                    │  per-file parser routing         │
                    └────────────────┬────────────────┘
                                     │ NormalizedEvent
                    ┌────────────────▼────────────────┐
                    │     Async Event Bus (pub-sub)    │
                    │  Bounded ring buffer (10K cap)   │
                    │  Back-pressure on slow consumers │
                    └──┬─────────────┬──────────────┬─┘
                       │             │              │
              ┌────────▼──┐  ┌──────▼──────┐  ┌───▼────────┐
              │ Rule Engine│  │ ML Pipeline │  │ Subscribers│
              │ Sliding    │  │ Login IF    │  │ Persister, │
              │ windows,   │  │ Network Z+IF│  │ SSE / WS   │
              │ thresholds │  │ DNS RF+heur │  │ clients    │
              └────────┬───┘  └──────┬──────┘  └───┬────────┘
                       │             │             │
                       ▼             ▼             ▼
              ┌──────────────────────────────────────┐
              │         SQLite + FTS5 (WAL)          │
              │  Events  Alerts  Rules  Full-text    │
              └──────────────────┬───────────────────┘
                                 │
              ┌──────────────────▼───────────────────┐
              │          FastAPI REST + WS            │
              │  /api/v1/events  /alerts  /stats     │
              │  /ws/events  /api/v1/events/stream   │
              └──────────────────┬───────────────────┘
                                 │
              ┌──────────────────▼───────────────────┐
              │       React Dashboard (Vite)         │
              │  Timeline  Heatmap  Network Graph    │
              │  Live Feed  Alerts  Top Sources      │
              └──────────────────────────────────────┘
```

A watchdog-based collector tails the log files in real time and detects log rotation by tracking inodes. Each file goes to a parser chosen by its name (auth, dns, or the syslog fallback), and the parser emits a `NormalizedEvent` frozen dataclass. Events are published to an in-memory async event bus backed by a bounded ring buffer. Subscribers consume them concurrently: the ML pipeline and rule engine run detections, the event persister batch-writes every event to SQLite (triggers keep the FTS5 index in sync), and WebSocket/SSE clients receive live pushes. Alerts from the detectors are stored alongside the events. The FastAPI layer serves REST endpoints with full-text search (FTS5) and pushes events live over WebSocket.

## Detection capabilities

### ML-based detectors

| Detector | Model | How it works |
|----------|-------|-------------|
| Login anomaly | Isolation Forest | Extracts temporal and behavioral features from auth events (hour-of-day, day-of-week, IP frequency, success/failure ratio). Trains on a rolling 30-day baseline. Anomaly scores are normalized to `[0.0, 1.0]`. |
| Network traffic | Z-score + Isolation Forest | Keeps a rolling baseline of traffic snapshots (bytes in/out, packet counts, unique IPs, port entropy). Per-feature Z-scores flag individual spikes, and the Isolation Forest catches multi-dimensional anomalies the Z-scores miss. |
| DNS classification | Random Forest + Heuristics | The feature vector includes Shannon entropy, label length, digit ratio, consonant ratio, hex pattern density, and dot count. Queries are classified as `NORMAL`, `TUNNELING`, or `DGA`. A heuristic fallback keeps detection working without training data. Fed by the dnsmasq query-log parser (see [Ingesting real logs](#ingesting-real-logs)). |

### Rule-based detectors

| Rule | Trigger condition | Severity |
|------|-------------------|----------|
| `BRUTE_001` | 10 or more SSH password failures from the same IP within 5 minutes | High |
| `USER_001` | 8 or more different usernames in failed SSH logins from the same IP within 5 minutes | High |
| `PRIV_001` | A sudo success that follows a sudo failure by the same user within 2 minutes | Critical |
| `SCAN_001` | 50 or more distinct destination ports from the same IP within 1 minute | Medium |
| `WEB_001` | A request for `/.env` (or a variant such as `/.env.local`) or `/.git/config`. One alert per address per 10 minutes | High |
| `EXFIL_001` | A flow whose outbound bytes are more than 3 robust standard deviations (median and MAD of log bytes) above the sending host's own history, and at least 10 times that host's median flow. Needs 30 earlier flows from the host; flows that fire are not added to its history. At most one alert per host per 10 minutes, and 30 flagged flows in a row become the host's new baseline | High |

Rules use sliding windows grouped per key (source IP or username), and a rule's window resets after it fires. Windows are measured on the log timestamps, so replaying a backlog gives the same alerts as reading the lines live. They also tolerate lines that arrive out of order, and one line with a badly skewed clock cannot clear a window's history. Syslog timestamps carry no year: next year, this year and last year are tried, and the latest one no more than a day ahead of now wins, so lines on either side of New Year land in the right year. Windows idle for an hour and host baselines idle for a day are dropped.

## Evaluation

`evals/` holds a labelled corpus and a runner that scores the detectors against it:

```bash
python -m evals.generate_corpus          # rebuild evals/corpus/ from the fixed seed
python -m evals.generate_corpus --check  # confirm the committed corpus matches the seed
python -m evals.run_scorecard            # full report, including every miss
python -m evals.run_scorecard --markdown # just the table below
```

The corpus is synthetic. I wrote it, and I also wrote and tuned the detectors, so treat these numbers as a regression check rather than evidence of how ThreatScope does on real traffic. It covers one simulated day: about 20,400 records of auth.log, dnsmasq and cron/systemd lines, plus network flow records fed in as normalized events (there is no network log parser yet). Each record belongs to one of 44 scenarios. The 27 attack scenarios name the detectors that should catch them. The 17 benign ones include near-misses: password typos, an office behind one NAT address, a script retrying a stale password every minute, an admin mistyping a sudo password, page loads that open 100+ connections, a monitor checking 30 ports a minute, a large git push, CDN hostnames, and malware-hash lookups over DNS.

The runner sends log lines through the real parsers and every event through `DetectionPipeline._process_event`. Only alert storage is swapped for a list. An alert counts against the scenario of the event that raised it. Precision is per alert, recall is per attack scenario and detector it names (four scenarios name two, so there are 29 pairs), and the last column counts false alerts raised on benign scenarios per 1,000 benign events.

Results on 2026-12-25:

| Detector | Alerts | TP | FP | Precision | Recall (scenarios) | False alerts / 1k benign |
|---|---:|---:|---:|---:|---:|---:|
| `BRUTE_001` | 13 | 13 | 0 | 100.0% | 62.5% (5/8) | 0.00 |
| `USER_001` | 9 | 9 | 0 | 100.0% | 100.0% (4/4) | 0.00 |
| `PRIV_001` | 9 | 1 | 8 | 11.1% | 50.0% (1/2) | 0.47 |
| `SCAN_001` | 22 | 22 | 0 | 100.0% | 50.0% (2/4) | 0.00 |
| `EXFIL_001` | 28 | 11 | 17 | 39.3% | 75.0% (3/4) | 1.00 |
| `DNS_TUNNELING` | 132 | 100 | 32 | 75.8% | 66.7% (2/3) | 1.76 |
| `DNS_DGA` | 26 | 2 | 24 | 7.7% | 50.0% (1/2) | 1.41 |
| `LOGIN_ANOMALY` | 0 | 0 | 0 | n/a | 0.0% (0/2) | 0.00 |
| **OVERALL** | **239** | **158** | **81** | **66.1%** | **62.1% (18/29)** | **4.63** |

`USER_001`'s clean row says little. Its threshold started at 5, fired once on the office behind one NAT address, and was raised to 8 with that scenario in view.

Before the fixes that came with this corpus, the same corpus gave 4,287 alerts at 9.1% precision and 195.1 false alerts per 1,000 benign events. The rule engine windowed events by arrival time instead of log time, SCAN_001 counted connections instead of distinct ports, PRIV_001 fired on every sudo, EXFIL_001 had no baseline, and the auth parser dropped IPv6 clients and keyboard-interactive failures. PRIV_001 no longer flags a sudo command that succeeds on the first try.

EXFIL_001's precision looks low because it is counted per alert. Each host now raises at most one exfiltration alert per 10 minutes. That cut its true-positive alerts from 168 to 11, while the false alerts barely moved (19 to 17).

Recall fell from 15 to 14 of 25 attack scenarios, because four of the earlier hits came from those bugs: arrival-time windows caught the slow brute force and the slow scan, counting every probe caught the horizontal sweep, and firing on every sudo caught the "NOT in sudoers" attempts. Fixing the parser added the IPv6 and keyboard-interactive brute force, and the new baseline added the bulk upload.

Known misses, which the runner prints as `GAP`:

- `LOGIN_ANOMALY` never fires. The pipeline creates the Isolation Forest but never trains it, so every login scores 0. The network anomaly model is not wired into the pipeline at all.
- Brute force that is slow (one guess a minute), spread over many IPs, or collapsed by rsyslog into "message repeated N times" lines.
- `PRIV_001` misses "user NOT in sudoers" attempts, because no success follows them. It fires when an admin mistypes a sudo password once, which matches the rule as written.
- `SCAN_001` misses slow scans and horizontal sweeps of one port across many hosts.
- `EXFIL_001` has a cold start: a host's first 30 flows go into its history without being scored, so a bulk upload from a host with no flow history yet is missed. It also fires on the heavy tail of ordinary browsing. After 30 flagged flows in a row it treats the new size as normal for that host. That is also an evasion route: an attacker who sends 30 large flows back to back, with no ordinary traffic in between, gets at least one alert and is then accepted as the host's new normal, so later uploads at that size go unflagged. Chunks of a split upload that stay under the threshold still join the host's history, so a long chunked upload is flagged less and less as it goes on.
- The DNS heuristics miss tunnels that split data into short labels and letters-only DGA names. They flag UUID-style SaaS hostnames as DGA and MD5 hash lookups as tunnels.
- Nothing looks for persistence, such as a malicious cron job or a new UID-0 account.

## Tech stack

| Layer | Technology | Why |
|-------|-----------|-----|
| Backend | Python 3.11+, FastAPI, uvicorn | Async-native, high throughput, type-safe with `from __future__ import annotations` |
| Storage | SQLite with WAL mode, FTS5 | Zero-config, ACID-compliant, full-text search on event fields without an external search engine |
| ML | scikit-learn, NumPy | Standard implementations of Isolation Forest and Random Forest |
| Event bus | asyncio Queue + deque ring buffer | Lock-free pub-sub with bounded memory and back-pressure for slow consumers |
| Frontend | React 19, TypeScript (strict), Vite, Tailwind CSS | Typed components, sub-second HMR, utility-first styling |
| Visualization | Recharts, D3.js (force layout) | Recharts for time-series and bar charts, D3 for the interactive network topology graph |
| Desktop | Tauri 2.x (Rust) | ~10MB binary vs Electron's ~150MB, native system tray and notifications |
| CI/CD | GitHub Actions | Python 3.11/3.12/3.13 matrix, frontend type-check + build, cross-platform Tauri releases |
| Quality | ruff, mypy (strict), pytest, ESLint | Lint + type-check enforced in CI; 195 tests across unit, integration, and security suites |

## Quick start

### Prerequisites

- Python 3.11+
- Node.js 22+
- (Optional) Rust toolchain for Tauri desktop builds

### Backend

```bash
# Clone and set up
git clone https://github.com/mal0ware/Threatscope.git
cd Threatscope

# Create virtual environment and install dependencies
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Start the server with demo data
python3 -m api.main --demo
```

The `--demo` flag seeds ~450 synthetic events on startup (brute force attacks, port scans, DNS queries, baseline traffic) and replays a live attack burst through the event bus. The dashboard has data right away, and the detectors have already fired real alerts.

### Frontend

```bash
cd frontend
npm ci
npm run dev
```

Open `http://localhost:5173`. The dashboard connects to the API at `http://127.0.0.1:8000` and starts streaming events in real time.

## Usage

### Server options

```bash
python3 -m api.main [OPTIONS]

  --demo     Seed synthetic attack data on startup
  --debug    Enable debug logging and Swagger docs at /docs
  --host     Bind address (default: 127.0.0.1)
  --port     Bind port (default: 8000)
```

### Ingesting real logs

By default the server tails these files and skips any that don't exist:

| Path | Parser | Events produced |
|------|--------|-----------------|
| `/var/log/auth.log` | Auth | `ssh_failed`, `ssh_success`, `ssh_invalid_user`, `sudo_command`, `sudo_failed`, `ssh_brute_force` |
| `/var/log/nginx/access.log` (add it to the list) | Web access | `http_request` |
| `/var/log/syslog` | Syslog | `syslog_<process>` with keyword-inferred severity |
| `/var/log/dnsmasq.log` | DNS | `dns_query` with domain, record type, and client IP |

To change the list, set `THREATSCOPE_LOG_SOURCES` to comma-separated paths. Each file's parser is picked from its name: names containing `auth`/`secure` go to the auth parser, `dns` to the dnsmasq parser, `access` to the web access log parser, and anything else to the syslog parser.

```bash
export THREATSCOPE_LOG_SOURCES="/var/log/secure,/var/log/dnsmasq.log"
python3 -m api.main
```

The DNS parser reads dnsmasq query logs. dnsmasq is a sensible default for home-lab and small-office resolvers, and it is also the resolver inside Pi-hole. To use it as a source, enable query logging in `/etc/dnsmasq.conf`:

```
log-queries
log-facility=/var/log/dnsmasq.log
```

The parser handles both dnsmasq line shapes: syslog-routed lines (`Apr  9 14:22:01 gateway dnsmasq[817]: query[A] example.com from 192.168.1.50`) and direct `log-facility` files, which have no hostname field. Only client-attributed `query[...]` lines become events; `forwarded`/`reply`/`cached` lines are ignored. Queries for tunnel-capable record types (`TXT`, `NULL`, `ANY`) are ingested at `low` severity instead of `info`, and every queried domain goes through the DNS tunneling/DGA classifier.

Note: reading files under `/var/log` may require running the server with elevated privileges or adding your user to the appropriate group (e.g. `adm` on Debian/Ubuntu).

### Dashboard widgets

| Widget | Description |
|--------|------------|
| Stats Cards | Total events, last-hour count, open alerts, critical alert count |
| Threat Timeline | Stacked area chart of events bucketed by severity over time |
| Activity Heatmap | 24-hour x 7-day grid with color intensity mapped to event volume |
| Network Map | Force-directed graph of IP communication; blue nodes are internal, red are external |
| Live Feed | Real-time WebSocket event stream with connection status indicator |
| Alerts Table | Active alerts with one-click acknowledge and expandable threat narratives |
| Top Sources | Horizontal bar chart of the most active source IPs |

## API reference

REST endpoints are prefixed with `/api/v1`. The WebSocket (`/ws/events`) and the health check (`/health`) are served at the root.

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/v1/events/search` | Search events with filters, FTS5 full-text search, pagination |
| `GET` | `/api/v1/events/stream` | SSE stream of real-time events |
| `GET` | `/api/v1/events/{id}` | Retrieve a single event by ID |
| `GET` | `/api/v1/alerts` | List alerts with severity/status filters |
| `POST` | `/api/v1/alerts/{id}/acknowledge` | Acknowledge an alert |
| `GET` | `/api/v1/stats/overview` | Dashboard summary statistics |
| `GET` | `/api/v1/stats/heatmap` | 24h x 7d activity heatmap data |
| `GET` | `/api/v1/anomalies` | List anomalies by minimum score |
| `GET` | `/api/v1/anomalies/{id}/narrative` | Get threat narrative for an alert |
| `WS` | `/ws/events` | WebSocket push for real-time events (50 connection limit, keepalive pings) |
| `GET` | `/health` | Health check |

The search endpoint accepts `q` (FTS5 query), `severity`, `source`, `event_type`, `source_ip`, `start`/`end` (ISO 8601), `sort`, `order`, `limit`, and `offset`.

With `--debug`, interactive API docs are served at `/docs`.

## Testing

```bash
# Run the full suite
pytest tests/ -v

# Run by category
pytest tests/unit/ -v          # 140 unit tests
pytest tests/integration/ -v   # 21 integration tests
pytest tests/security/ -v      # 34 security tests

# Linting and type checking
ruff check .
mypy agent/ ml/ api/ --ignore-missing-imports

# Frontend
cd frontend
npx tsc --noEmit    # type check
npm run build       # production build
```

The 195 tests cover:
- Parser correctness (auth log, syslog, dnsmasq DNS queries, parser routing, edge cases, immutability)
- Event bus pub-sub (subscribe, unsubscribe, ring buffer eviction, slow consumers)
- Event persistence (bus-to-SQLite writes, FTS indexing of persisted rows, bad-event isolation)
- ML models (Isolation Forest training/scoring, DNS feature extraction, Z-score flagging)
- Rule engine (threshold triggers, per-key grouping, window resets, log-time windows, out-of-order and skewed events, idle-state eviction, distinct-port scans, sudo failure-then-success, robust per-host exfiltration baselines, alert dedupe and re-baselining, alert generation)
- Timestamps (yearless syslog lines on both sides of New Year, leap days)
- Eval corpus (committed corpus matches the seeded generator, labels are complete, the scorecard runner replays it)
- Threat narrator (template rendering, fallback behavior)
- API integration (search, filtering, full-text search, malformed-query 400s, pagination, error handling, stats)
- File tailer (event publishing, existing content skip, missing source handling)
- Demo data (replayed events satisfy detector and schema contracts)
- Config (log source defaults and env overrides)
- Security (JWT verification, scope enforcement, rate-limit 429s, WebSocket-handshake auth, auth-disabled passthrough)

## Security posture

| Concern | Mitigation |
|---------|-----------|
| SQL injection | All database queries use parameterized placeholders. Zero string interpolation in SQL. |
| Input validation | Regex-validated event IDs, allowlisted enum values for severity/source/sort, `Query` constraints on all parameters. |
| XSS | React's JSX escaping by default. Raw log content is rendered as text, never through `dangerouslySetInnerHTML`. |
| Authentication | Optional HS256 JWT bearer-token auth (`api/middleware/auth.py`). Tokens carry a `read` or `admin` scope and an expiry. Read-only routes require `read`; mutating/config routes require `admin`. Off unless configured (see below). |
| Rate limiting | Per-IP fixed-window limiter honoring `rate_limit_per_minute` (`api/middleware/ratelimit.py`). Over-budget requests get `429 Too Many Requests` with a `Retry-After` header. |
| Connection limits | WebSocket connections are capped at 50 concurrent. |
| CORS | Restricted to the configured dashboard origin. No wildcard origins in production. |
| Resource exhaustion | Bounded event bus ring buffer (10K). Slow WebSocket consumers are dropped, not buffered indefinitely. |
| File access | The log tailer only reads explicitly registered paths. No user-controlled file reads. |
| Static analysis | ruff `S` rules (Bandit) run in CI and catch hardcoded secrets, insecure function usage, and common vulnerability patterns. |

### Authentication

JWT authentication only turns on when `THREATSCOPE_JWT_SECRET` is set to a non-empty value. With no secret configured (the default), the API serves the local demo and dashboard without tokens, so `python -m api.main --demo` and local development need no setup. Once a secret is set, every request to a protected route must carry a valid token.

```bash
# Enable auth by setting a strong secret (32+ bytes recommended).
export THREATSCOPE_JWT_SECRET="$(openssl rand -hex 32)"

# Issue a token. Read scope for dashboards/consumers, admin for write access.
python -m api.issue_token --scope read
python -m api.issue_token --scope admin --expiry-minutes 1440

# Call the API with the token.
curl -H "Authorization: Bearer <token>" http://127.0.0.1:8000/api/v1/stats/overview
```

| Scope | Grants access to |
|-------|------------------|
| `read` | `GET` routes: search, stats, anomalies, alert listing, SSE/WS streams |
| `admin` | Everything `read` allows, plus mutating routes (e.g. `POST /api/v1/alerts/{id}/acknowledge`) |

Scope is enforced by HTTP method: read methods (`GET`/`HEAD`) require `read`, and mutating methods (`POST`/`PUT`/`PATCH`/`DELETE`) require `admin`. Missing or malformed tokens return `401` with a `WWW-Authenticate: Bearer` header; valid tokens with too narrow a scope return `403`. The `/health` probe is always public. WebSocket (`/ws/events`) and SSE (`/api/v1/events/stream`) clients that cannot set an `Authorization` header may pass the token as a `?token=` query parameter.

### Rate limiting

A per-IP fixed-window limiter caps each client at `THREATSCOPE_RATE_LIMIT` requests per 60-second window (default 60). Going over returns `429 Too Many Requests` with a `Retry-After` header. Set `THREATSCOPE_RATE_LIMIT=0` to disable it. Counters are kept in process, so this only limits a single node. A horizontally scaled deployment should add a shared store or put a proxy-level limiter in front of the API.

**Deployment note:** the server binds to `127.0.0.1` by default. If you expose the API beyond localhost, set `THREATSCOPE_JWT_SECRET` and ideally put it behind a TLS-terminating reverse proxy.

## Project structure

```
threatscope/
├── agent/                    # Log collection and parsing
│   ├── config.py             # Centralized settings (frozen dataclass, env var overrides)
│   ├── event_bus.py          # Async pub-sub with bounded ring buffer
│   ├── collectors/
│   │   └── file_tailer.py    # Watchdog-based tailer with inode rotation detection
│   └── parsers/
│       ├── base.py           # NormalizedEvent schema, LogParser ABC
│       ├── auth.py           # SSH auth log parser (failed/success/brute/sudo)
│       ├── dns.py            # dnsmasq query-log parser (domain/type/client)
│       └── syslog.py         # RFC 3164 syslog parser
├── api/                      # FastAPI REST API
│   ├── main.py               # App factory, lifespan management, CLI entrypoint
│   ├── routes/
│   │   ├── events.py         # Search, stream (SSE), single event retrieval
│   │   ├── alerts.py         # Alert listing and acknowledgment
│   │   ├── stats.py          # Overview stats and heatmap
│   │   ├── anomalies.py      # Anomaly listing and threat narratives
│   │   └── websocket.py      # WebSocket push with keepalive (auth-gated)
│   ├── middleware/
│   │   ├── auth.py           # JWT bearer auth, scope enforcement (config-gated)
│   │   └── ratelimit.py      # Per-IP fixed-window rate limiter
│   ├── issue_token.py        # CLI to mint scoped JWTs
│   └── models/
│       ├── database.py       # SQLite manager (WAL, FTS5 + sync triggers, CHECK constraints)
│       └── persistence.py    # Event bus -> SQLite batch persister
├── ml/                       # Detection pipeline
│   ├── pipeline.py           # Orchestrator — subscribes to bus, runs all detectors
│   ├── narrator.py           # Threat narrative generation (template + optional API)
│   ├── dns_analysis.py       # Shannon entropy, structural DNS analysis
│   ├── models/
│   │   ├── login_anomaly.py  # Isolation Forest for auth behavior
│   │   ├── network_anomaly.py # Z-score + IF hybrid for traffic patterns
│   │   └── dns_classifier.py # Random Forest + heuristic DNS classification
│   └── rules/
│       ├── detection.py      # Rule definitions (frozen dataclasses)
│       └── engine.py         # Sliding-window evaluation engine
├── frontend/                 # React + TypeScript dashboard
│   ├── src/
│   │   ├── App.tsx           # Dashboard layout
│   │   ├── components/       # StatsCards, Timeline, Heatmap, NetworkMap, etc.
│   │   ├── hooks/            # useAPI, useWebSocket (auto-reconnect)
│   │   └── lib/              # API client, TypeScript interfaces
│   └── src-tauri/            # Tauri v2 desktop wrapper (Rust)
│       └── src/main.rs       # System tray, native menu, window management
├── evals/
│   ├── generate_corpus.py    # Seeded generator for the labelled synthetic corpus
│   ├── run_scorecard.py      # Replays the corpus through the pipeline, prints the scorecard
│   └── corpus/               # events.jsonl + scenarios.json (generated, committed)
├── scripts/
│   └── generate_demo_data.py # Synthetic event seeder + live replay burst (brute force, port scan, DNS, baseline)
├── tests/
│   ├── unit/                 # Parser, ML model, rule engine, event bus tests
│   ├── integration/          # API endpoint and file tailer tests
│   └── security/             # Auth, scope, rate-limit, WebSocket-auth tests
├── .github/workflows/
│   ├── ci.yml                # Lint + type-check + test (Python 3.11-3.13 matrix)
│   └── release.yml           # Cross-platform Tauri desktop builds on tag push
├── pyproject.toml            # ruff, mypy strict, pytest config
└── requirements.txt          # Python dependencies
```

## Desktop app

ThreatScope includes a [Tauri 2.x](https://v2.tauri.app/) desktop shell:

- System tray with quick-access menu (Show Dashboard / Quit)
- Native notification support for critical alerts
- ~10MB binary footprint (Rust + system WebView, no bundled Chromium)

**Status:** prebuilt desktop binaries are not published yet. The bundle
config declares the Python API as a sidecar binary (`externalBin`), but the
packaging step that would produce it (PyInstaller per platform) is not wired
into the release pipeline, so `npx tauri build` currently fails at the
bundling stage. Until that lands, run the stack from source (`make dev` /
`make demo`), which is the fully supported path.

## CI/CD

CI runs on every push and pull request to `main`:

- Backend: ruff lint, mypy strict type checking, pytest across Python 3.11, 3.12, and 3.13
- Frontend: TypeScript strict compilation, Vite production build

The release pipeline triggers on version tags (`v*`):

- It attempts native desktop builds for Linux, macOS, and Windows.
- These builds are currently blocked on the API sidecar packaging step (see
  [Desktop app](#desktop-app)), so v0.1.0 is a source release.

## License

[MIT](LICENSE)
