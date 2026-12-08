# INTRIQO Attack Simulation Lab

Interactive terminal demonstration for the INTRIQO IDS pipeline.  
Runs on the deployed Dell server (Ubuntu 26.04 LTS, `/opt/intriqo/current`).

---

## Overview

The simulator provides a colour-coded menu of nine options:

| Option | Scenario | Input type |
|--------|----------|------------|
| 1 | TCP Port Scan | Live lab (10.77.0.10 → 10.77.0.20) |
| 2 | UDP Port Scan | Live lab (10.77.0.10 → 10.77.0.20) |
| 3 | SYN Flood | Live lab (100 flows at 75 pkt/s) |
| 4 | Normal / Benign Traffic | Synthetic (thresholds above detection) |
| 5 | ML Anomaly Detection | Synthetic + Isolation Forest v2 |
| 6 | Hybrid Detection Demo | Live lab + ML inference pipeline |
| 7 | Replay Supported Attack PCAP | Offline PCAP (operator-supplied) |
| 8 | View INTRIQO Service Status | systemd + API + topology |
| 9 | View Agent Reasoning Logs | Control Plane API + local log |

All live traffic is strictly confined to four Linux network namespaces
(`intriqo-attacker`, `intriqo-victim`, `intriqo-switch`, `intriqo-monitor`).
No packets reach the physical network.  No firewall rules, deployed services,
database schemas, or ML models are modified.

---

## Prerequisites

### On the Dell server

| Requirement | Notes |
|-------------|-------|
| INTRIQO release installed | `/opt/intriqo/current/bin/intriqo-engine` must be executable |
| INTRIQO services running | `systemctl status intriqo.target` |
| `python3` | Standard on Ubuntu 26.04 |
| `curl` | Standard |
| `iproute2` | Standard (`ip` command) |
| `tcpreplay` | Required only for option 7 (PCAP replay) |
| SSH reverse tunnel from Victus | Required only for LLM agent reasoning |

### Demo lab topology

The live simulation options (1, 2, 3, 6) require the namespace topology to be
running.  Set it up once per reboot:

```bash
sudo /opt/intriqo/current/scripts/lab/intriqo-demo.sh setup
```

Verify it is up:

```bash
sudo /opt/intriqo/current/scripts/lab/intriqo-demo.sh status
```

If the topology is already set up from a previous session, bring it back:

```bash
sudo /opt/intriqo/current/scripts/lab/intriqo-demo.sh up
```

### ML artifacts

Options 5 and 6 expect the trained model files at:

```
/opt/intriqo/current/share/intriqo/models/controlled-v2/isolation-forest-v2/
  model.joblib
  threshold.json
  feature_schema.json
  model_metadata.json
/opt/intriqo/current/share/intriqo/contracts/features/flow_features_v2.json
```

These are part of the INTRIQO release and should already be present on the
deployed Dell server.

---

## Deployment — copying the demo files to Dell

From this repository on your development machine:

```bash
# Replace <dell-host> with the server's hostname or IP address.
rsync -av scripts/demo/ sysadmin@<dell-host>:/home/sysadmin/intriqo-demo/scripts/demo/
```

Or using `scp`:

```bash
scp -r scripts/demo/ sysadmin@<dell-host>:/home/sysadmin/intriqo-demo/scripts/demo/
```

---

## Launching the interactive menu

```bash
sudo bash /home/sysadmin/intriqo-demo/scripts/demo/attack-simulator.sh
```

The script **must run as root** (or with `sudo`) because it needs to:

- Enter network namespaces (`ip netns exec`) to run the capture engine and
  generate traffic.
- Read the service-token credential file.

---

## Credential file location

The script reads tokens from:

```
/opt/intriqo/current/etc/service-tokens.env
```

This file is written by the INTRIQO launcher and contains:

```
INTRIQO_CONTROL_PLANE_TOKEN=<engine/spool bearer token>
INTRIQO_OPERATOR_TOKEN=<operator bearer token>
```

No credentials are hardcoded.  If this path differs on your deployment, set
the `CREDENTIAL_FILE` environment variable before running:

```bash
CREDENTIAL_FILE=/path/to/service-tokens.env \
  sudo -E bash scripts/demo/attack-simulator.sh
```

---

## What each option actually does

### Option 1 — TCP Port Scan

1. Verifies the demo topology is running.
2. Starts the C++ engine on `tap-intriqo` inside `intriqo-monitor` namespace
   with `--sink http`.
3. Calls `generate-demo-traffic.sh port-scan`, which runs
   `security-lab/controlled_v2/traffic.py port-scan` inside the
   `intriqo-attacker` namespace: 10 unique TCP destination ports, 20 attempts,
   20 pkt/s.
4. Stops the engine gracefully.
5. Retrieves the `PORT_SCAN` event from `/api/v1/events`.
6. Displays detection summary and triggers the agent investigation workflow.

### Option 2 — UDP Port Scan

Same flow as option 1 but uses `udp-port-scan`: 10 bounded UDP probes.
The engine's flow parser and port-scan detector handle UDP traffic.

### Option 3 — SYN Flood

Same flow as option 1 but uses `syn-flood`: 100 unique 5-tuples at 75 SYN/s.
The `SynFloodDetector` raises a `SYN_FLOOD` event.

### Option 4 — Normal / Benign Traffic

Runs the engine in `--synthetic` mode with 5 unique-port SYNs but sets the
`--portscan-unique-port-threshold` to 20.  The synthetic source does not cross
the detection threshold, so no alert is generated — confirming benign baseline.
No raw capture socket is opened.

### Option 5 — ML Anomaly Detection

1. Runs the engine in `--synthetic` mode with `--feature-output` and
   `--feature-schema flow_features.v2`, which writes `flow_features.v2` JSONL
   to a temporary directory.
2. Invokes `python3 -m intriqo_ml.ml_worker` with the locked
   `controlled-v2/isolation-forest-v2` model artifacts.
3. Displays flows extracted, flows analysed, anomalous / non-anomalous counts,
   individual anomaly scores, detection threshold, and inference latency.
4. Submits **at most one** anomaly event to the spool for the agent workflow.
   Never manufactures or modifies scores.

### Option 6 — Hybrid Detection Demo

1. Starts the engine on `tap-intriqo` with both `--sink file` and
   `--feature-output` active simultaneously.
2. Generates TCP port-scan traffic through the lab.
3. Stops the engine.
4. Runs the ML worker on the extracted features.
5. Displays both the IDS deterministic result (`PORT_SCAN`) and the ML result
   side by side.
6. Submits the IDS event to the agent workflow.

### Option 7 — PCAP Replay

Looks for `.pcap` / `.pcapng` files in `/home/sysadmin/intriqo-demo/pcaps/`
and `${INSTALL_ROOT}/share/intriqo/pcaps/`.  If found, presents a numbered
list and replays the selected file through the engine with `--pcap FILE --sink
http`.  Explicitly labelled as **OFFLINE REPLAY** in the output.

If no PCAP files are present, the option reports the exact reason and shows
the manual command to run a replay directly.

### Option 8 — Service Status

Checks:
- `systemctl` status for all known INTRIQO services.
- Control Plane `/ready` endpoint.
- Event count in the database via `/api/v1/events`.
- Lab topology namespace presence.
- Spool file size and line count.
- Engine binary presence.
- Ollama endpoint (`127.0.0.1:11435`).

### Option 9 — Agent Reasoning Logs

Fetches the five most recent findings from `/api/v1/findings` and displays:
- Agent name, finding status, confidence.
- LLM reasoning verdict: `ACCEPTED`, `REJECTED`, `TIMEOUT`, or `DETERMINISTIC`.
- Finding summary.

Also tails the local agent log file if present.

---

## Safety guarantees

- **No public IP addresses** — all traffic uses `10.77.0.0/24` loopback namespaces.
- **No arbitrary target input** — target addresses are fixed by the lab profile.
- **No external scanning** — the script never calls `nmap` or any internet-facing tool.
- **No firewall changes** — the script never modifies `iptables`, `nftables`, or `ufw`.
- **No destructive operations** — no files are deleted, no services are restarted.
- **Bounded traffic** — SYN flood is capped at 100 flows; port scans at 20 attempts.
- **Automatic cleanup** — the capture engine is killed and temp directories removed
  on `Ctrl+C`, `EXIT`, or any abnormal termination.
- **Event ID deduplication** — events are submitted to the spool and deduplicated
  by `event_id` before reaching the Control Plane.
- **At-most-one ML event** — only the first anomaly from an ML run is submitted to
  the agent workflow.

---

## Troubleshooting

| Symptom | Likely cause | Fix |
|---------|--------------|-----|
| "Lab topology is not running" | Namespaces not created | `sudo intriqo-demo.sh setup` |
| "INTRIQO_CONTROL_PLANE_TOKEN not found" | Credential file absent | Start INTRIQO services; check `CREDENTIAL_FILE` |
| "Control Plane not responding" | Backend not running | `systemctl start intriqo.target` |
| "ML artifact not found" | Model not deployed | Copy `ml/artifacts/models/controlled-v2/` to the release share |
| "No events retrieved" | Spool delivery lag | Wait 5–10 s; check the dashboard directly |
| "Engine exited prematurely" | Interface not found | Verify `intriqo-monitor` namespace and `tap-intriqo` interface exist |
| "Ollama not responding" | SSH tunnel down | Re-establish the reverse tunnel from Victus: `ssh -R 11435:localhost:11434 sysadmin@dell` |

---

## Files created by this demo

| Path | Purpose |
|------|---------|
| `/tmp/intriqo-demo-*/` | Unique temp dirs per simulation run; deleted on exit |
| `/home/sysadmin/intriqo-demo/pcaps/` | Optional operator-supplied PCAP files |

No other paths are written.

---

## Architecture diagram (data flow)

```
┌───────────────────────────────────────────────────────────────────┐
│  attack-simulator.sh (root)                                       │
│                                                                   │
│  Option 1/2/3/6                     Option 5/6                    │
│  ┌─────────────────────┐            ┌──────────────────────────┐  │
│  │  generate-demo-     │            │  intriqo-engine          │  │
│  │  traffic.sh         │            │  --synthetic             │  │
│  │  (attacker ns)      │            │  --feature-output ...    │  │
│  └────────┬────────────┘            └──────────┬───────────────┘  │
│           │ packets                             │ flow_features.v2 │
│           ▼                                     ▼                  │
│  ┌─────────────────────┐            ┌──────────────────────────┐  │
│  │  intriqo-engine     │            │  intriqo_ml.ml_worker    │  │
│  │  tap-intriqo        │            │  (Isolation Forest v2)   │  │
│  │  (monitor ns)       │            └──────────┬───────────────┘  │
│  └────────┬────────────┘                       │ ML_ANOMALY event │
│           │ event (HTTP)                        │                  │
│           ▼                                     ▼                  │
│  ┌─────────────────────────────────────────────────────────────┐  │
│  │  INTRIQO Control Plane  (http://127.0.0.1:18000)            │  │
│  │  POST /api/v1/events  →  spool deduplication  →  database   │  │
│  │  Auto-trigger INVESTIGATION task  →  agent poller           │  │
│  └────────┬────────────────────────────────────────────────────┘  │
│           │                                                        │
│           ▼                                                        │
│  ┌─────────────────────────────────────────────────────────────┐  │
│  │  Agent Workflow                                             │  │
│  │  Investigation → Threat Intel → Correlation → Response      │  │
│  │  LLM: Qwen 2.5 7B  (127.0.0.1:11435 via SSH tunnel)        │  │
│  │  Deterministic policy evaluation always applied             │  │
│  └────────┬────────────────────────────────────────────────────┘  │
│           │                                                        │
│           ▼                                                        │
│  GET /api/v1/findings  →  display reasoning receipt               │
│  Dashboard:  https://127.0.0.1:18443                              │
└───────────────────────────────────────────────────────────────────┘
```
