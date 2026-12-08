# INTRIQO Attack Simulation Lab

Interactive terminal demonstration for the INTRIQO IDS pipeline.  
Targets the RC3 release installed on the Dell server (`/opt/intriqo/current`).

---

## Quick start

```bash
# Copy the script from the repository
rsync -av scripts/demo/ sysadmin@<dell-host>:/home/sysadmin/intriqo-demo/scripts/demo/

# Launch
sudo bash /home/sysadmin/intriqo-demo/scripts/demo/attack-simulator.sh
```

---

## Menu

| Option | Scenario | Input type |
|--------|----------|------------|
| 1 | TCP Port Scan | Live loopback (`--interface lo`) or synthetic fallback |
| 2 | UDP Port Scan | Synthetic TCP-SYN probe — see note below |
| 3 | SYN Flood | Synthetic (lowered detector thresholds) |
| 4 | Normal / Benign Traffic | Synthetic (thresholds above detection) |
| 5 | ML Anomaly Detection | Synthetic + Isolation Forest v2 |
| 6 | Hybrid Detection Demo | Live loopback + ML, or synthetic + ML |
| 7 | Replay Supported Attack PCAP | Offline PCAP (operator-supplied) |
| 8 | View INTRIQO Service Status | systemd + API + credential + spool checks |
| 9 | View Agent Reasoning Logs | Control Plane API + journalctl |

> **Note — Option 2 (UDP Port Scan):** the engine `--synthetic` source generates
> TCP SYN packets only; it cannot produce UDP flows.  Option 2 therefore runs
> a TCP SYN probe burst with a clear warning, and explains how to run a genuine
> UDP scan using the lab topology
> (`scripts/lab/intriqo-demo.sh setup` + `generate-demo-traffic.sh udp-port-scan`).

---

## RC3 deployment configuration

The script honours these environment overrides.  All defaults match the RC3
installed layout; override only what differs on your server.

| Variable | Default | Purpose |
|----------|---------|---------|
| `CREDENTIAL_FILE` | `/etc/intriqo/secrets/engine-token` | Engine bearer-token file — KEY=VALUE or bare token (see below) |
| `ML_PYTHON` | `/home/sysadmin/intriqo-demo/ml-venv/bin/python` | Venv Python interpreter (provides joblib, sklearn, pydantic, numpy) |
| `ML_SRC` | `/home/sysadmin/intriqo-demo/ml/src` | Staged `intriqo_ml` source tree (set as `PYTHONPATH`) |
| `ML_ARTIFACTS_DIR` | `/opt/intriqo/current/share/intriqo/models/controlled-v2/isolation-forest-v2` | Trained model directory |
| `ML_FEATURE_CONTRACT_PATH` | `/home/sysadmin/intriqo-demo/flow_features_v2.json` | Feature contract JSON (staged alongside ML source) |
| `ML_STAGING_DIR` | `/home/sysadmin/intriqo-demo` | Staging area; ML run directories are created **outside** this path |
| `ENGINE_BIN` | `/opt/intriqo/current/bin/intriqo-engine` | Engine binary |
| `SPOOL_FILE` | `/var/lib/intriqo/engine/events.jsonl` | Engine event spool |
| `API_PORT` | `18000` | Control Plane API port |
| `DASHBOARD_PORT` | `18443` | Dashboard HTTPS port |

Export overrides before running:

```bash
export CREDENTIAL_FILE=/etc/intriqo/secrets/engine-token
sudo -E bash /home/sysadmin/intriqo-demo/scripts/demo/attack-simulator.sh
```

---

## Prerequisites

| Requirement | Check |
|-------------|-------|
| INTRIQO RC3 installed | `/opt/intriqo/current/bin/intriqo-engine` must be executable |
| INTRIQO services running | `systemctl status intriqo.target` |
| `python3` | Standard on Ubuntu 26.04 |
| `curl` | Standard |
| ML venv | `ls /home/sysadmin/intriqo-demo/ml-venv/bin/python` |
| `intriqo_ml` source staged | `ls /home/sysadmin/intriqo-demo/ml/src/intriqo_ml/` |
| Feature contract | `ls /home/sysadmin/intriqo-demo/flow_features_v2.json` |
| `nmap` | Required for live loopback capture (options 1 and 6); synthetic fallback activates automatically if absent |

---

## Credential file format

`/etc/intriqo/secrets/engine-token` supports two formats transparently:

**KEY=VALUE** (searched first):
```
INTRIQO_CONTROL_PLANE_TOKEN=eyJhbGciOiJIUzI1NiIsInR5...
```

**Bare token** (used if no `INTRIQO_CONTROL_PLANE_TOKEN=` line is found):
```
eyJhbGciOiJIUzI1NiIsInR5...
```

Lines starting with `#` and blank lines are ignored in both cases.  
The token value is never echoed, logged, or interpolated into messages.

For operator-token polling (agent workflow status), set:

```bash
export INTRIQO_OPERATOR_TOKEN=<operator-jwt>
```

Agent polling is optional and degrades gracefully when the token is absent.

---

## Live loopback capture (options 1 and 6)

Options 1 (TCP Port Scan) and 6 (Hybrid Detection) use the engine's
`--interface lo` mode when `nmap` is available:

1. Engine opens a raw capture socket on `lo` with a BPF filter restricting
   capture to `tcp dst portrange 10080-10089` on `127.0.0.1`.
2. `nmap -sS` sends a SYN scan across those 10 ports.
3. The PortScanDetector fires and writes the event to a file-sink JSONL.
4. The event is appended to the spool for delivery.

If `nmap` is not installed, both options fall back to `--synthetic` mode
automatically with a warning.  Install nmap for the full demonstration:

```bash
sudo apt install nmap
```

---

## ML output directories

The ML worker rejects output paths inside the input (staging) or artifact
directories.  To satisfy this constraint the script creates each run's
working directory **outside** `ML_STAGING_DIR`, using:

```bash
mktemp -d /home/sysadmin/intriqo-ml-results-XXXXXX
```

This directory is adjacent to (not inside) `/home/sysadmin/intriqo-demo`
and is removed automatically on script exit.

---

## Spool write access

The script appends events to `/var/lib/intriqo/engine/events.jsonl` for
delivery by the existing `intriqo-spool` service.  Running as root is
required by the namespace and capture operations; the spool file must also
be writable by root.

Option 8 (Service Status) reports whether the spool is writable before any
simulation is run.  If it is not, ask your system administrator to grant
write access — do not weaken the file's group or world permissions.

---

## Agent reasoning logs (option 9)

Option 9 queries two sources:

1. **Control Plane API** — `GET /api/v1/findings` — shows the five most
   recent agent findings including LLM verdict (ACCEPTED / REJECTED / TIMEOUT
   / DETERMINISTIC) and finding summary.  Requires `INTRIQO_OPERATOR_TOKEN`.

2. **journalctl** — `journalctl -u intriqo-agents -n 40` — shows the last
   40 lines from the systemd unit.  Falls back to flat log files in
   `/var/log/intriqo/` if present.

---

## What each simulation does

### Option 1 — TCP Port Scan

**Live path (nmap present):**
```
engine --interface lo --filter 'tcp dst portrange 10080-10089' --sink file
  nmap -sS -p 10080-10089 127.0.0.1
  → PortScanDetector fires → PORT_SCAN event
  → event appended to spool → agent workflow
```

**Synthetic fallback:**
```
engine --synthetic --synthetic-unique-ports 10 --portscan-threshold 10
  → PORT_SCAN event → spool → agent workflow
```

### Option 2 — UDP Port Scan

Synthetic TCP SYN probe with explicit UNAVAILABLE warning for native UDP.
Demonstrates the detection pipeline and event schema; UDP requires the
lab topology (`scripts/lab/intriqo-demo.sh`).

### Option 3 — SYN Flood

```
engine --synthetic --synthetic-unique-ports 20
       --synflood-minimum-attempts 20 --synflood-minimum-rate 10
  → SynFloodDetector fires → SYN_FLOOD event → spool → agent workflow
```

Thresholds are lowered to values the synthetic source can produce.  No
real flood traffic is generated; no host network is affected.

### Option 4 — Benign Traffic

```
engine --synthetic-unique-ports 5 --portscan-unique-port-threshold 20
  → 0 events produced → "benign confirmed"
```

### Option 5 — ML Anomaly Detection

```
engine --synthetic --sink file --feature-output RUNDIR/flow_features.jsonl
       --feature-schema flow_features.v2
  PYTHONPATH=/home/sysadmin/intriqo-demo/ml/src \
    ml-venv/python -m intriqo_ml.ml_worker flow_features.jsonl
      --output RUNDIR/ml_anomalies.jsonl
      --ledger RUNDIR/ml_ledger.db
      --stats  RUNDIR/ml_stats.json
  → at-most-one anomaly appended to spool → agent workflow
```

### Option 6 — Hybrid Detection

**Live path (nmap present):** engine captures on `lo` with feature extraction
active (`--sink file --feature-output`), nmap generates the scan, then the
ML worker scores the captured flows.

**Synthetic fallback:** same as option 5 but also captures IDS events.

### Option 7 — PCAP Replay

```
engine --pcap FILE --sink file --output RUNDIR/events.jsonl
  → events appended to spool
```

Looks for PCAP files in `ML_STAGING_DIR/pcaps/` and
`INSTALL_ROOT/share/intriqo/pcaps/`.

---

## Safety guarantees

| Property | Implementation |
|----------|---------------|
| No public IP addresses | Live capture BPF-filtered to `127.0.0.1`; synthetic uses RFC 5737 `192.0.2.0/24` |
| No external network | `--interface lo` only; no physical interface opened |
| No firewall changes | No `iptables`/`nftables`/`ufw` calls |
| No backend modifications | Read-only API calls only; engine uses file-sink |
| No model modifications | Locked SHA-256 hashes verified by ML worker |
| No spool permission weakening | Script never recommends chmod o+w or group changes |
| Bounded live traffic | nmap SYN scan: 10 ports, 1 retry, 5 s timeout |
| Bounded synthetic traffic | ≤20 packets per run |
| At-most-one ML event | Only the first anomaly is submitted to the spool |
| Automatic cleanup | `trap cleanup EXIT INT TERM` removes run directories |
| Event ID deduplication | Handled by the existing `intriqo-spool` service |
| No hardcoded credentials | Token read from file at runtime; never logged |

---

## Troubleshooting

| Symptom | Cause | Fix |
|---------|-------|-----|
| `Credential file not found` | Wrong path | `export CREDENTIAL_FILE=/etc/intriqo/secrets/engine-token` |
| `Engine token empty` | File is empty or unrecognised format | Verify file has `INTRIQO_CONTROL_PLANE_TOKEN=...` or a bare JWT |
| `Control Plane not responding` | Service down | `systemctl start intriqo.target` |
| `ML artifact not found` | Wrong `ML_ARTIFACTS_DIR` | `export ML_ARTIFACTS_DIR=/correct/path` |
| `ML source directory not found` | ML not staged | `export ML_SRC=/home/sysadmin/intriqo-demo/ml/src` |
| `Feature contract not found` | Wrong path | `export ML_FEATURE_CONTRACT_PATH=/home/sysadmin/intriqo-demo/flow_features_v2.json` |
| `worker outputs must be outside input and artifact directories` | Old run-dir logic | Ensure script version ≥ this release; run dirs now use `/home/sysadmin/intriqo-ml-results-*` |
| `ML Python not found` | Venv missing | `python3 -m venv /home/sysadmin/intriqo-demo/ml-venv && ml-venv/bin/pip install -r ml/requirements-runtime.txt` |
| `Spool file is NOT writable` | Permission | Contact system administrator; do not chmod o+w |
| `nmap not found` | Not installed | `sudo apt install nmap` — options 1 and 6 use synthetic fallback until then |
| `Capture engine exited prematurely` | Interface or filter issue | Check engine log in run dir; script automatically falls back to synthetic |
| `No anomalies detected` | Synthetic flows score below threshold | Expected; use option 1 to see IDS event |
| `No agent finding received` | Agents not running or no operator token | `systemctl status intriqo-agents`; `export INTRIQO_OPERATOR_TOKEN=...` |
| `unknown terminal type` | TERM unset | Script sets `TERM=xterm` automatically |
