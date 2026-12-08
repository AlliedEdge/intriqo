# INTRIQO Attack Simulation Lab

Interactive terminal demonstration for the INTRIQO IDS pipeline.  
Targets the RC3 release installed on the Dell server (`/opt/intriqo/current`).

---

## Quick start

```bash
# One-time: set up the demo staging directory (sysadmin home)
mkdir -p /home/sysadmin/intriqo-demo/runs
mkdir -p /home/sysadmin/intriqo-demo/pcaps

# Copy the script from the repository
rsync -av scripts/demo/ sysadmin@<dell-host>:/home/sysadmin/intriqo-demo/scripts/demo/

# Launch
sudo bash /home/sysadmin/intriqo-demo/scripts/demo/attack-simulator.sh
```

---

## Menu

| Option | Scenario | Input type |
|--------|----------|------------|
| 1 | TCP Port Scan | Synthetic (192.0.2.10 → 198.51.100.20) |
| 2 | UDP Port Scan | Synthetic TCP fallback — see note below |
| 3 | SYN Flood | Synthetic (lowered detector thresholds) |
| 4 | Normal / Benign Traffic | Synthetic (thresholds above detection) |
| 5 | ML Anomaly Detection | Synthetic + Isolation Forest v2 |
| 6 | Hybrid Detection Demo | Synthetic IDS + ML inference pipeline |
| 7 | Replay Supported Attack PCAP | Offline PCAP (operator-supplied) |
| 8 | View INTRIQO Service Status | systemd + API + credential + spool checks |
| 9 | View Agent Reasoning Logs | Control Plane API + local log file |

> **Note — Option 2 (UDP Port Scan):** the engine `--synthetic` source generates
> TCP SYN packets only; it cannot produce UDP flows.  Option 2 therefore runs
> a TCP probe burst with a clear warning, and explains how to run a genuine UDP
> scan using the lab topology (`scripts/lab/intriqo-demo.sh setup` +
> `generate-demo-traffic.sh udp-port-scan`).

---

## RC3 deployment configuration

The script honours these environment overrides.  All defaults match the RC3
installed layout; override only what differs on your server.

| Variable | Default | Purpose |
|----------|---------|---------|
| `CREDENTIAL_FILE` | `/etc/intriqo/secrets/engine-token` | Single-line bare bearer token for the engine |
| `ML_PYTHON` | `/home/sysadmin/intriqo-demo/ml-venv/bin/python` | Python interpreter with `intriqo_ml` installed |
| `ML_ARTIFACTS_DIR` | `/opt/intriqo/current/share/intriqo/models/controlled-v2/isolation-forest-v2` | Trained model directory |
| `ML_FEATURE_CONTRACT_PATH` | `/opt/intriqo/current/share/intriqo/contracts/features/flow_features_v2.json` | Feature contract JSON |
| `ML_STAGING_DIR` | `/home/sysadmin/intriqo-demo` | Writable staging area for ML run directories |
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
| `intriqo_ml` in venv | `ml-venv/bin/python -m intriqo_ml.ml_worker --help` |
| Spool writable by root | `ls -l /var/lib/intriqo/engine/events.jsonl` |

The script does **not** require `ip`/`iproute2` — all simulations use
`--synthetic` mode and no network namespaces.

---

## Credential file format

RC3 stores the engine bearer token as a plain single-line file:

```
/etc/intriqo/secrets/engine-token
```

Content: one line, the bare JWT, no `KEY=` prefix.  The script reads this
with `read_engine_token()` (strips whitespace, no KEY= parsing).

For operator-token polling (agent workflow status), set:

```bash
export INTRIQO_OPERATOR_TOKEN=<operator-jwt>
```

Agent polling is optional and degrades gracefully when the token is absent.

---

## Spool file permissions

The script appends events to `/var/lib/intriqo/engine/events.jsonl` so the
existing `intriqo-spool` service can deliver them to the Control Plane.

The spool file is owned by the `intriqo-engine` service user.  Running the
script as root is usually sufficient, but if the spool is mode `640`:

```bash
sudo chmod o+w /var/lib/intriqo/engine/events.jsonl
# or add root to the intriqo-engine group:
sudo usermod -aG intriqo-engine root
```

Option 8 (Service Status) reports whether the spool is writable before any
simulation is run.

---

## ML staging directories

Options 5 (ML Anomaly) and 6 (Hybrid) create a unique subdirectory under
`ML_STAGING_DIR/runs/` for each simulation run.  This satisfies the ML
worker's path-isolation requirement (output, ledger, and stats files must be
outside the artifact directory).

```
/home/sysadmin/intriqo-demo/
├── ml-venv/           ← Python venv with intriqo_ml
├── runs/
│   ├── demo-abc123/   ← one per simulation run (deleted on exit)
│   │   ├── flow_features.jsonl
│   │   ├── ml_anomalies.jsonl
│   │   ├── ml_ledger.db
│   │   └── ml_stats.json
│   └── ...
└── pcaps/             ← operator-supplied PCAP files (option 7)
```

Run directories are removed automatically on script exit or `Ctrl+C`.

---

## What each simulation actually does

### Options 1, 2, 3 — Port Scan / SYN Flood (synthetic)

```
engine --synthetic --sink file --output RUNDIR/events.jsonl [thresholds]
  → events.jsonl appended to /var/lib/intriqo/engine/events.jsonl
  → intriqo-spool delivers to Control Plane
  → agent workflow triggered
```

**Option 1 (TCP Port Scan):** 20 SYNs across 10 unique ports — matches default
`PortScanDetector` thresholds exactly → `PORT_SCAN` event.

**Option 2 (UDP Port Scan):** runs the same TCP probe with a warning that
native UDP requires the lab topology.

**Option 3 (SYN Flood):** 20 SYNs across 20 unique source ports with detector
thresholds lowered to `minimum-attempts=20`, `minimum-rate=10`, `window=5s`
→ `SYN_FLOOD` event from the existing `SynFloodDetector`.

### Option 4 — Benign Traffic (synthetic)

```
engine --synthetic-unique-ports 5 --portscan-unique-port-threshold 20
  → 0 events produced → "benign confirmed"
```

### Option 5 — ML Anomaly Detection

```
engine --synthetic --sink file --feature-output RUNDIR/flow_features.jsonl \
       --feature-schema flow_features.v2
  → ml-venv/bin/python -m intriqo_ml.ml_worker flow_features.jsonl
      --output RUNDIR/ml_anomalies.jsonl
      --ledger RUNDIR/ml_ledger.db
      --stats  RUNDIR/ml_stats.json
  → at-most-one anomaly appended to spool
```

### Option 6 — Hybrid Detection

Runs options 1 and 5 on the same synthetic traffic in a single engine
invocation (`--sink file --feature-output` active together).

### Option 7 — PCAP Replay

```
engine --pcap FILE --sink file --output RUNDIR/events.jsonl
  → events appended to spool
```

Looks for PCAP files in `ML_STAGING_DIR/pcaps/` and
`INSTALL_ROOT/share/intriqo/pcaps/`.  Reports clearly if none are found.

---

## Safety guarantees

| Property | Implementation |
|----------|---------------|
| No public IP addresses | All synthetic traffic uses RFC 5737 `192.0.2.0/24` |
| No network namespace required | `--synthetic` mode, no `ip netns exec` |
| No firewall changes | No `iptables`/`nftables`/`ufw` calls anywhere |
| No backend modifications | Read-only API calls only; engine uses file-sink |
| No model modifications | Locked SHA-256 hashes verified by ML worker |
| Bounded traffic | Synthetic source: ≤20 packets per run |
| At-most-one ML event | Only the first anomaly is submitted to the spool |
| Automatic cleanup | `trap cleanup EXIT INT TERM` removes run directories |
| Event ID deduplication | Handled by the existing `intriqo-spool` service |
| No hardcoded credentials | Token read from file at runtime; never logged |

---

## Troubleshooting

| Symptom | Cause | Fix |
|---------|-------|-----|
| `Credential file not found` | Wrong path | `export CREDENTIAL_FILE=/etc/intriqo/secrets/engine-token` |
| `Engine token empty` | File is empty or wrong format | Verify file contains a bare JWT (no `KEY=` prefix) |
| `Control Plane not responding` | Service down | `systemctl start intriqo.target` |
| `ML artifact not found` | Wrong `ML_ARTIFACTS_DIR` | `export ML_ARTIFACTS_DIR=/correct/path` |
| `ML Python not found` | Venv missing | Create: `python3 -m venv /home/sysadmin/intriqo-demo/ml-venv && ml-venv/bin/pip install -e ml/` |
| `Spool file is NOT writable` | Permission | `sudo chmod o+w /var/lib/intriqo/engine/events.jsonl` |
| `No anomalies detected` | Synthetic flows score below threshold | Expected for benign demo; use option 1 to see IDS event instead |
| `No agent finding received` | Agents not running or token absent | Check `systemctl status intriqo-agents`; set `INTRIQO_OPERATOR_TOKEN` |
| `unknown terminal type` / garbled menu | TERM unset | Script sets `TERM=xterm` automatically as fallback |
| `SYN_FLOOD not detected` | Thresholds | Option 3 lowers thresholds to match synthetic source; check engine log |

---

## Architecture (data flow)

```
attack-simulator.sh
│
│  Options 1–4, 7
│  ┌──────────────────────────────────────────┐
│  │  intriqo-engine --synthetic / --pcap     │
│  │  --sink file --output RUNDIR/events.jsonl │
│  └────────────────┬─────────────────────────┘
│                   │ JSONL events
│                   ▼
│  Options 5–6 also:
│  ┌──────────────────────────────────────────┐
│  │  intriqo-engine --feature-output         │
│  │  --feature-schema flow_features.v2       │
│  └────────────────┬─────────────────────────┘
│                   │ flow_features.v2 JSONL
│                   ▼
│  ┌──────────────────────────────────────────┐
│  │  ml-venv/python -m intriqo_ml.ml_worker  │
│  │  Isolation Forest v2                     │
│  └────────────────┬─────────────────────────┘
│                   │ ML_ANOMALY events (at-most-one)
│                   ▼
│  append_to_spool() → /var/lib/intriqo/engine/events.jsonl
│                   │
│                   ▼
│  intriqo-spool (systemd service)
│  deduplicate by event_id → POST /api/v1/events
│                   │
│                   ▼
│  INTRIQO Control Plane (http://127.0.0.1:18000)
│  Auto-trigger INVESTIGATION task
│                   │
│                   ▼
│  Agent workflow:
│  Investigation → Threat Intel → Correlation → Response
│  LLM: Qwen 2.5 7B (127.0.0.1:11435 — SSH tunnel from Victus)
│  Deterministic policy evaluation always applied
│                   │
│                   ▼
│  GET /api/v1/findings → display reasoning receipt
│
└── Dashboard: https://127.0.0.1:18443
```
