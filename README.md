# Network Traffic Analyzer

Rule-based local packet capture and detection demo (FastAPI + Scapy) built for interview use.

## Architecture (how it works)

- **Packet capture** (`app/capture.py`): Scapy sniffs TCP/UDP packets from a chosen interface.
- **Parsing**: Each packet is converted into a structured `PacketEvent` (Pydantic model).
- **Rules** (`app/analyzer.py`): A transparent rule engine evaluates port-scan, SYN-flood, and sensitive-port access.
- **Storage** (`app/storage.py`): Packets and alerts are written to a local SQLite DB (`data/traffic.db`).
- **Delivery** (`app/main.py` + `app/realtime.py`):
  - REST: `/stats`, `/alerts`, `/demo/scan`
  - WebSocket: `/traffic/live` streams live packets + alerts to the UI.
- **UI** (`app/templates/index.html`, `app/static/*`): Displays rolling stats, live tables, and alerts.

---

## What it does

- Captures **local-only** traffic (loopback preferred if available).
- Parses **IP** (IPv4/IPv6), **TCP**, and **UDP** headers into structured events.
- Applies **explainable rules**:
  - Port scan (distinct destination ports per source IP in a time window)
  - SYN flood (count of SYN-only packets per source IP in a time window)
  - Unusual/sensitive port access (ports of interest flagged as low severity)
- Persists everything to **SQLite** and streams detections to the browser.

---

## Detection logic (transparent, rule-based)

### 1) Port scan (`rule="port_scan"`, severity `high`)

Triggered when:

- For a given `source_ip`, the engine observes **≥ `N` distinct destination ports**
- within **`port_scan_window_seconds`** seconds.

Defaults from `app/config.py`:

- `NTA_PORT_SCAN_THRESHOLD` (default **10**)
- `NTA_PORT_SCAN_WINDOW_SECONDS` (default **10**)

Evidence recorded in the alert:

- `distinct_ports` (sorted list)
- `window_seconds`

Cooldown:

- Alerts are rate-limited by `NTA_ALERT_COOLDOWN_SECONDS` (default **30**) per `(rule, source_ip)`.

### 2) SYN flood (`rule="syn_flood"`, severity `critical`)

Triggered when:

- For a given `source_ip`, the engine observes **≥ `syn_flood_threshold` SYN packets**
- within **`syn_flood_window_seconds`** seconds.

Important detail:

- Only packets with TCP flags containing **SYN** and **not ACK** are counted (SYN-only).

Defaults:

- `NTA_SYN_FLOOD_THRESHOLD` (default **20**)
- `NTA_SYN_FLOOD_WINDOW_SECONDS` (default **5**)

Evidence recorded:

- `syn_count`
- `window_seconds`

Cooldown:

- Same cooldown mechanism per `(rule, source_ip)` using `NTA_ALERT_COOLDOWN_SECONDS` (default **30**).

### 3) Unusual / sensitive port access (`rule="unusual_port"`, severity `low`)

Triggered when:

- A packet targets any of these destination ports:
  - **23**, **3389**, **445**, **5900**, **3306**, **1433**

Defaults: hard-coded set in `app/analyzer.py`.

Evidence recorded:

- `port`
- `protocol`

Note:

- This rule is not wrapped in the cooldown logic (every matching packet generates an alert).

---

## Configuration (environment variables)

These are read by `app/config.py` via `os.getenv("NTA_...")`. Useful during interviews and demos.

- `NTA_INTERFACE` (optional): interface name to sniff from (e.g., `lo`, `Ethernet`, `Npcap Loopback Adapter`).
  - If unset, the app tries to auto-select a loopback interface, otherwise falls back to the first working interface.
- `NTA_DB_PATH` (default `data/traffic.db`): where SQLite DB is stored.
- `NTA_BPF` (default `tcp or udp`): Scapy capture filter (passed to the sniffer as `bpf_filter` / BPF in `app/capture.py`).
- `NTA_RETENTION_SECONDS` (default `3600`): configured retention window.
  - **Note:** the current codebase includes `purge_older_than(...)` in `TrafficStore`, but does not wire periodic purging into the running app.
- `NTA_PORT_SCAN_THRESHOLD` (default `10`)
- `NTA_PORT_SCAN_WINDOW_SECONDS` (default `10`)
- `NTA_SYN_FLOOD_THRESHOLD` (default `20`)
- `NTA_SYN_FLOOD_WINDOW_SECONDS` (default `5`)
- `NTA_ALERT_COOLDOWN_SECONDS` (default `30`)

---

## Prerequisites

- Python **3.11+**
- Packages listed in `requirements.txt` / `pyproject.toml`
- **Windows notes (Scapy):**
  - Packet capture/sending with Scapy commonly requires **Npcap**.
  - Elevated privileges may be required.

---

## Run locally

### 1) Install

Use `uv` if available:

```bash
uv sync
```

Or with pip:

```bash
pip install -r requirements.txt
```

### 2) Start the server

```bash
uv run python main.py
```

This runs `app.main:app` via `uvicorn` on port **8000**.

### 3) Open the dashboard

- UI: **http://127.0.0.1:8000**
- Live feed: WebSocket at **/traffic/live**

---

## Demo with fake attack traffic (recommended)

The simulator supports two modes:

- `demo` (default): calls `POST /demo/scan` to inject synthetic `PacketEvent` objects into the backend.
  - Does **not** require raw packet sending privileges.
- `raw`: sends real crafted SYN packets using Scapy.
  - Requires Scapy/Npcap permissions.
- `both`: does raw SYN packets + demo API injection.

### Example (default demo injection)

```bash
python simulate_attack.py --target 127.0.0.1 --start-port 20 --end-port 60
```

### Example (raw crafted SYN packets)

```bash
python simulate_attack.py --target 127.0.0.1 --start-port 20 --end-port 60 --mode raw
```

### Example (raw + demo)

```bash
python simulate_attack.py --target 127.0.0.1 --start-port 20 --end-port 60 --mode both
```

Useful flags:

- `--delay` (default `0.05`): sleep between packets
- `--iface`: override Scapy interface selection
- `--api-url` (default `http://127.0.0.1:8000/demo/scan`)

---

## REST API

### `GET /stats`

Returns aggregate stats used to hydrate the dashboard:

- `total_packets`
- `total_alerts`
- `packets_per_second`
- `top_talkers` (top src IPs by packet count and bytes)
- `protocol_breakdown`
- `recent_packets` (PacketEvent list)
- `recent_alerts` (AlertEvent list)

### `GET /alerts?limit=50`

Returns newest alerts (descending by timestamp).

Response shape:

- `{ "items": [ ... ] }`

### `POST /demo/scan`

Injects synthetic packets into the backend so rules can trigger without raw capture.

Payload model (`DemoScanRequest`):

- `source_ip` (default `10.0.0.5`)
- `target_ip` (default `127.0.0.1`)
- `start_port` (default `20`)
- `end_port` (default `60`)
- `delay` (default `0.0`)

---

## WebSocket API (live streaming)

### `WS /traffic/live`

- Sends an initial message:
  - `{ "type": "snapshot", "payload": <stats window> }`
- Then streams incremental messages:
  - `{ "type": "packet", "payload": <PacketEvent> }`
  - `{ "type": "alert", "payload": <AlertEvent> }`

The UI subscribes automatically when the page loads.

---

## Database / storage details (SQLite)

DB location:

- `data/traffic.db` by default (`NTA_DB_PATH` can override).

Tables:

### `packets`

- `id` (autoincrement)
- `ts` (real / epoch seconds)
- `iso_ts` (ISO timestamp string)
- `src_ip`, `dst_ip`
- `src_port`, `dst_port`
- `protocol` (`TCP`, `UDP`, or `OTHER`)
- `tcp_flags`
- `packet_size`
- `summary` (packet.summary())
- `interface`

### `alerts`

- `id` (autoincrement)
- `ts` (real / epoch seconds)
- `iso_ts`
- `rule` (e.g., `port_scan`, `syn_flood`, `unusual_port`)
- `severity` (`low`, `high`, `critical`)
- `source_ip`, `destination_ip`, `destination_port`
- `message`
- `evidence_json` (JSON string; loaded back into `AlertEvent.evidence`)

---

## Capture notes / troubleshooting

- Only sniff interfaces you own/control.
- **Windows + Scapy:**
  - Install **Npcap**.
  - Run terminal as Administrator if capture/sending fails.
- Interface selection:
  - If `NTA_INTERFACE` is unset, the app prefers loopback-like interfaces; otherwise uses the first working interface.
- Live dashboard:
  - If the WebSocket disconnects, the UI shows **Offline** and stops live updates.
- Retention:
  - `NTA_RETENTION_SECONDS` is configured, but automatic purging is not currently executed as part of runtime.

---

## Why this is interview-friendly

The focus is on **simple, explainable signals** rather than black-box ML:

- thresholds are explicit
- evidence is stored with the alert
- rules are easy to reason about and tune during discussion
