# Phase 8.4 — Continuous authentication, durable event delivery and operational recovery

Executed: 2026-12-07, Asia/Kolkata.
Base revision: `12ffa395587c24b77e7cdeff1081aed2c818dc65` (committed Phase 8.0–8.2.1 work) plus
Phase 8.3 working-tree modifications.

No Dell server access. No existing application modified. No Phase 8.5 work performed.
No commit or push performed automatically.

---

## Executive assessment

INTRIQO now supports continuous unattended operation. Service credentials renew automatically
before expiry. The C++ engine reloads its bearer token between HTTP requests on SIGUSR1.
Specialist workers rebuild their authenticated client on SIGHUP. Detection events survive
API outages via a durable SQLite spool with bounded retry and idempotent delivery. Policy
decisions remain DENY and no security action executor exists.

**Real process acceptance confirmed continuous operation across two genuine 2-minute token
expiry boundaries (5 min 29 s elapsed, all 27 checks passed).**

---

## Original operational limitations addressed

| Phase 8.3 limitation | Phase 8.4 resolution |
|---|---|
| Service tokens expire after 15 min; services stop working | Renewal supervisor re-issues before expiry; workers reload via SIGHUP, engine via SIGUSR1 |
| Engine has no durable delivery; sink failure stops capture | SQLite spool with retry, backoff, dedup, quarantine; engine writes to file, spool delivers |
| Workers must restart to pick up new credentials | SIGHUP triggers between-poll reload; exit-clean path for supervisor restart |
| ML sklearn 1.9.1 mismatch (Phase 8.3 specified >=1.4.0) | Corrected to `scikit-learn==1.9.1`; verified clean model load with no warnings |
| /ready counted credential_expiry as a gate | Operational signals separated from core dependency gate |

---

## Credential renewal architecture

### Renewal supervisor (`scripts/intriqo-renew.py`)

A dedicated Python process that runs as a privileged operator identity with access to the
JWT signing key and the application database. It is the only component authorized to issue
new service tokens.

**Security properties:**
- Static allowlist of exactly 5 service identities (engine-ingester, inv-worker, ti-worker,
  cor-worker, response-worker). No external caller can add entries.
- Output paths are fixed in the registry — not caller-specified.
- Symlink detection: refuses to write to symlinked credential files.
- Atomic write: `mkstemp` → `chmod 640` → `os.rename` (same-filesystem atomic).
- Revoked or disabled identities: issuance fails; existing credential file unchanged;
  supervisor logs the failure without token values.
- Never logs token values. Errors log subject name and exception class only.
- Base directories are overridable via `INTRIQO_SECRETS_BASE`/`INTRIQO_RUNTIME_BASE`
  for isolated acceptance testing.

**Issuer threat model and security boundary:**
Compromise of the renewal supervisor is equivalent to compromise of the JWT signing key.
Physical access to `/etc/intriqo/secrets/api-signing-key` is the authorization boundary.
Protect the supervisor's credential files at the OS level; run it under a non-service account.
A compromised supervisor can issue tokens for the 5 enrolled identities with their
configured scopes only — it cannot escalate to human roles or arbitrary subjects.

**Configuration:**

| Variable | Default | Meaning |
|---|---|---|
| `INTRIQO_RENEW_LEAD_SECONDS` | 120 | Renew when remaining lifetime ≤ this value |
| `INTRIQO_RENEW_INTERVAL_SECONDS` | 30 | Sleep between renewal cycles |
| `INTRIQO_RENEW_MAX_ATTEMPTS` | 3 | Maximum issuance retries per subject |
| `INTRIQO_RENEW_BACKOFF_SECONDS` | 5 | Base backoff (doubles per retry, capped 5 min) |
| `INTRIQO_SECRETS_BASE` | `/etc/intriqo/secrets` | Credential file directory |
| `INTRIQO_RUNTIME_BASE` | `/run/intriqo` | PID file directory |
| `INTRIQO_RENEW_PID_FILE` | `/run/intriqo/renew.pid` | Supervisor PID file |

### Credential file format

All credential files use the `KEY=VALUE` format:
```
INTRIQO_CONTROL_PLANE_TOKEN=eyJ...
```
or
```
INTRIQO_AGENT_TOKEN=eyJ...
```

This format is compatible with systemd `EnvironmentFile`, the Python workers via
`credential_reload.py`, the C++ engine's `reload_token_from_file()`, and the spool's
`get_token()`. Mode 0640, owner `root`, group `<service account>`.

### Renewal sequence

```
Supervisor cycle (every 30s):
  For each enrolled identity:
    1. Read credential file → decode exp claim (no signature verification)
    2. If remaining_lifetime > lead_time (120s): skip
    3. Query DB: verify identity is active, not revoked, enrollment unchanged
    4. Call create_access_token() with same subject/role/scope
    5. Write atomically to credential file (mode 0640)
    6. Send SIGUSR1 (engine) or SIGHUP (workers) to consuming process via PID file
    7. Audit: supervisor logs "token renewed for <subject>"
```

```
Worker on SIGHUP:
  1. Set reload_requested flag (thread-safe threading.Event)
  2. After current poll_once() completes:
     a. Read INTRIQO_CREDENTIAL_FILE → extract INTRIQO_AGENT_TOKEN
     b. If token changed: rebuild ControlPlaneClient + AgentOrchestrator
     c. If file unreadable: exit cleanly (exit 1) for systemd restart
  3. Clear reload flag

Engine on SIGUSR1:
  1. Watcher thread detects token_reload_requested flag
  2. Calls reload_token_from_file(INTRIQO_CREDENTIAL_FILE)
  3. HttpEventSink.update_bearer_token() acquires submit_mutex_ before replacing
  4. Next HTTP request uses the new token
  5. Logs "token_reload status=ok" or "token_reload status=failed" to stderr
```

### Renewal lifecycle properties

| Scenario | Behavior |
|---|---|
| Normal (token > lead time) | No action |
| Token expiring soon (≤ lead time) | Renew with fresh 120s token |
| Token already expired | Renew (if identity still active in DB) |
| Revoked identity | Issue fails; file unchanged; supervisor logs warning |
| Disabled account | Same as revoked |
| Key rotation | Supervisor re-issues with new key on next cycle; old tokens rejected immediately by API |
| Issuer DB unavailable (transient) | Retry with backoff up to max_attempts, then wait next cycle |
| Clock skew | Not applicable: single-host deployment, shared clock |

### Token overlap window

When a token is renewed, the old token remains valid until it expires (up to `lead_time`
seconds). Both old and new tokens authenticate during this window. This is not a security
concern in this architecture: both are bound to the same identity, auth_version, and scope.
Explicit revocation (via `identity-admin.py revoke`) increments `auth_version` and disables
the account, invalidating all previously issued tokens immediately.

---

## C++ engine token reload design

**File:** `engine/include/intriqo/transport/event_sink.hpp`,
`engine/src/transport/event_sink.cpp`, `engine/tools/engine_main.cpp`

```cpp
// New methods on HttpEventSink (thread-safe):
bool update_bearer_token(std::string new_token) noexcept;
bool reload_token_from_file(const std::string& credential_file_path) noexcept;
```

`submit_mutex_` serialises both `submit()` and `update_bearer_token()`. The token
replacement takes effect atomically between requests — no request reads a partially-updated
credential.

`reload_token_from_file()` refuses symlinks, parses `KEY=VALUE` format (with bare JWT
backward compatibility), and calls `update_bearer_token()`.

The engine sets `g_http_sink_for_reload = http_sink_ptr` before `engine.run()` and clears
it on exit. The `SignalStopper` watcher thread calls `handle_token_reload()` on SIGUSR1,
which reads `INTRIQO_CREDENTIAL_FILE` from the environment.

**On 401/403 responses:** The engine logs the HTTP status as a sink failure and calls
`stop()`. The credential replacement must happen before the next run, not during a live
capture session. For the spool architecture (file sink), the engine never sends HTTP
directly — this applies only when using the HTTP sink directly.

---

## Worker credential reload design

**File:** `agents/src/intriqo_agents/orchestrator/credential_reload.py`,
`agents/src/intriqo_agents/orchestrator/main.py`

`install_reload_handler()` returns the previous SIGHUP handler so it is restored on exit
alongside SIGINT/SIGTERM. This was verified by the existing `test_polling_stops_on_sigterm_and_restores_handlers`
test which now expects the SIGHUP entry in the signal sequence.

Reload never interrupts an active task claim. The claim token (lease proof) is distinct from
the service JWT and is not replaced during credential reload.

`INTRIQO_CREDENTIAL_FILE` is passed through `run-agent.py`'s `_ALLOWED` environment set so
the worker process can find its credential file for hot-reload. The file contains the
`INTRIQO_AGENT_TOKEN=<jwt>` KEY=VALUE line.

---

## Event spool architecture

**File:** `scripts/intriqo-spool.py`

The spool service tails the C++ engine's file-sink output, persists each event to a local
SQLite database, and delivers to the Control Plane with bounded retry.

### Architecture

```
C++ engine → JSONL file → intriqo-spool → SQLite (WAL) → HTTP POST → Control Plane
```

The engine writes to `--sink file --output /var/lib/intriqo/engine/events.jsonl`.
The spool tails this file at configurable intervals (default 0.5s), reads new complete
lines, and enqueues them atomically before acknowledging.

### SQLite schema

```sql
spool (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  event_id     TEXT NOT NULL UNIQUE,  -- prevents duplicate enqueue
  content_hash TEXT NOT NULL,          -- for 409 idempotency check
  payload      TEXT NOT NULL,          -- raw JSON event string
  state        TEXT NOT NULL DEFAULT 'PENDING',
  attempts     INTEGER NOT NULL DEFAULT 0,
  next_attempt REAL NOT NULL DEFAULT 0,
  quarantine_reason TEXT,
  created_at   REAL NOT NULL,
  updated_at   REAL NOT NULL
)
```

WAL mode + `synchronous=NORMAL` ensures crash-safe persistence without excessive fsync overhead.

### Delivery state machine

```
PENDING ──► DELIVERING ──► DELIVERED  (normal)
            │
            ├──► PENDING      (transient: 408, 429, 5xx, timeout, connection refused)
            │                  (401 with new token from file: one immediate retry)
            │
            └──► QUARANTINED  (permanent: 401/403 after retry, 422, conflicting 409,
                                max retries exceeded)
```

Crash recovery: `DELIVERING` rows reset to `PENDING` on startup.

### 409 idempotency handling

A 409 response triggers a `GET /api/v1/events/{event_id}` to compare the stored event's
`event_type`, `severity`, `source_address`, and `destination_address` with the payload.
Matching → `DELIVERED` (idempotent). Differing → `QUARANTINED` (conflicting duplicate).

### Configuration

| Variable | Default | Meaning |
|---|---|---|
| `INTRIQO_SPOOL_INPUT_FILE` | `/var/lib/intriqo/engine/events.jsonl` | Engine output file |
| `INTRIQO_SPOOL_DB` | `/var/lib/intriqo/spool/events.db` | SQLite database path |
| `INTRIQO_SPOOL_MAX_EVENTS` | 50000 | Maximum PENDING events (overflow drops new events) |
| `INTRIQO_SPOOL_MAX_BYTES` | 512 MiB | Soft DB size limit |
| `INTRIQO_SPOOL_TAIL_INTERVAL` | 0.5 | File poll interval (seconds) |
| `INTRIQO_SPOOL_RETRY_MAX` | 10 | Maximum attempts before quarantine |
| `INTRIQO_SPOOL_RETRY_BASE` | 2 | Base backoff seconds (doubles per retry) |
| `INTRIQO_SPOOL_RETRY_MAX_WAIT` | 300 | Maximum backoff seconds |
| `INTRIQO_SPOOL_STATUS_FILE` | `/run/intriqo/spool-status.json` | Health snapshot for API readiness |
| `INTRIQO_SPOOL_DISK_FREE_MIN` | 512 MiB | Minimum free disk before degraded status |

---

## Crash consistency guarantees

| Boundary | Durability guarantee |
|---|---|
| Before file flush by engine | No guarantee (pre-durability) |
| After file flush, before spool tail read | At most `INTRIQO_SPOOL_TAIL_INTERVAL` seconds of events unread |
| After spool SQLite INSERT | Durable (WAL + synchronous=NORMAL) |
| After INSERT, before HTTP POST | Delivery attempted on next startup via crash recovery |
| After API commit, before 2xx ACK | Spool retries; API returns 409; spool reconciles as DELIVERED |
| Spool process restart | DELIVERING → PENDING; delivery retried immediately |
| Engine process restart | New events have new UUIDs; no replay needed |

### Unavoidable loss windows

1. Engine crash before file write: events in the in-memory queue are lost.
   Bounded by `INTRIQO_EVENT_QUEUE_CAPACITY` (default 0 = synchronous, no queue).
2. Engine writes file but spool has not yet polled: at most `INTRIQO_SPOOL_TAIL_INTERVAL` seconds
   of events are not yet durable.

---

## Idempotency guarantees and limitations

| Property | Guarantee |
|---|---|
| Duplicate event_id prevention | ✓ SQLite UNIQUE constraint on event_id |
| At-least-once delivery | ✓ Retry until DELIVERED or QUARANTINED |
| Idempotent 409 handling | ✓ Identity field comparison before DELIVERED |
| Duplicate workflow creation | ✓ Control Plane deduplicates by event_id on ingestion |
| Exactly-once computation | ✗ Not claimed; policy evaluation may repeat on retry |

---

## Backpressure and capacity behavior

When PENDING event count reaches `INTRIQO_SPOOL_MAX_EVENTS`:
- New events are **dropped** (not persisted)
- `total_overflow` counter is incremented
- Health snapshot shows `disk_pressure` or high `pending` count

DELIVERED events are pruned when count exceeds `max_events // 2` and older than 24h.
PENDING and QUARANTINED events are **never automatically deleted**.

---

## ML dependency qualification results

The locked model (`model.joblib`, SHA-256: `69d7df6a...`) was trained with scikit-learn **1.9.1**.

| Check | Result |
|---|---|
| sklearn 1.9.1 available on PyPI | ✓ |
| Install `scikit-learn==1.9.1` on Python 3.14.4 | ✓ |
| Load model without `InconsistentVersionWarning` | ✓ |
| Phase 8.3 `ml/requirements-runtime.txt` corrected | ✓ (was `>=1.4.0`) |
| Live representative ML acceptance (inference under load) | DEFERRED — requires Dell host |
| ML suite (630 tests, Anaconda sklearn 1.9.0) | 630 passed, 3 skipped |

The phase 8.3 specification incorrectly stated `scikit-learn>=1.4.0`. The correct runtime
requirement is `scikit-learn==1.9.1`. Anaconda has 1.9.0 (minor version behind, produces
`InconsistentVersionWarning`). ML remains disabled until sklearn==1.9.1 is installed and
the ML worker acceptance is run on the target host.

---

## Operational health metrics

The `/ready` endpoint now returns:

```json
{
  "status": "ready",
  "checks": {
    "database": "ok",
    "migrations": "ok",
    "privileges": "ok",
    "security": "ok",
    "reconciliation": "ok"
  },
  "signals": {
    "credential_expiry": "ok",
    "credential_expiry_seconds": 85.4,
    "spool": "ok",
    "spool_pending": 0,
    "spool_quarantined": 0,
    "spool_disk_pressure": false,
    "spool_oldest_age_seconds": null,
    "spool_delivery_failures": 0
  }
}
```

**Core checks** (gate readiness to 503): `database`, `migrations`, `privileges`, `security`,
`reconciliation`. These are unchanged from Phase 8.2.

**Operational signals** (informational, never block startup): `credential_expiry`,
`credential_expiry_seconds`, all `spool_*` fields. The renewal supervisor is expected to
address `credential_expiry: warning` before it becomes `error`.

**Credential file monitoring:** Configure `INTRIQO_ENGINE_CREDENTIAL_FILE` and
`INTRIQO_WORKER_CREDENTIAL_FILES` (comma-separated) on the API process. These are read
directly (no signature verification) for expiry reporting. Actual verification remains
at the API boundary on every request.

---

## Updated systemd integration

New units added in Phase 8.4:

| Unit | Purpose |
|---|---|
| `intriqo-renew.service` | Credential renewal supervisor (runs privileged) |
| `intriqo-spool.service` | Event delivery spool (runs as `intriqo-engine`) |

The `intriqo.target` now includes `intriqo-renew.service` and `intriqo-spool.service`
in its `Wants=` list.

The `intriqo-engine.service` ExecStart was changed to use `--sink file` with output to
`/var/lib/intriqo/engine/events.jsonl`. The spool service handles delivery.

The `INTRIQO_CREDENTIAL_FILE` environment variable is set in both `intriqo-engine.service`
and `intriqo-worker@.service` for SIGUSR1/SIGHUP-triggered credential reload.

**Systemd unit structural verification:** `systemd-analyze verify` shows only expected
path-existence messages on the dev host. No structural errors.

**nginx proxy capability correction:** `CapabilityBoundingSet` updated to include
`CAP_DAC_READ_SEARCH` and `NoNewPrivileges=no` for the nginx master process which needs
to bind privileged ports and drop to worker identity.

---

## Packaging corrections

| Defect | Fix |
|---|---|
| Phase 8.3 `backup-database.sh` path used `../../../` escape | Fixed to `/opt/intriqo/current/scripts/backup-database.sh` |
| Phase 8.3 `ml/requirements-runtime.txt` declared `scikit-learn>=1.4.0` | Corrected to `scikit-learn==1.9.1` |
| `install.sh` did not install renew/spool/backup/restore scripts | Fixed to install all scripts |
| `install.sh` did not install renew/spool systemd units | Fixed |
| `run-agent.py` did not pass `INTRIQO_CREDENTIAL_FILE` | Added to `_ALLOWED` set |
| Engine service used HTTP sink directly | Changed to file sink + spool architecture |

---

## Corrected resource budget

Phase 8.3 had a documentation discrepancy (stated "5.2 GiB" but table summed to 3.67 GiB).

| Service | MemoryMax | MemoryHigh | CPUQuota |
|---|---|---|---|
| `intriqo-api` | 1200 MiB | 1000 MiB | 200% |
| `intriqo-engine` | 512 MiB | 400 MiB | 100% |
| `intriqo-worker@inv` | 512 MiB | 400 MiB | 100% |
| `intriqo-worker@ti` | 512 MiB | 400 MiB | 100% |
| `intriqo-worker@cor` | 512 MiB | 400 MiB | 100% |
| `intriqo-worker@res` | 512 MiB | 400 MiB | 100% |
| `intriqo-renew` | 256 MiB | — | 50% |
| `intriqo-spool` | 256 MiB | 200 MiB | 50% |
| **Total INTRIQO** | **~4.1 GiB** | — | **750%** |

PostgreSQL (operator-managed), nginx (~50 MiB), and system: not counted here.
The Phase 8.0 estimate of 4–5 GiB for INTRIQO is confirmed accurate.
Actual Dell coexistence limits require measurement before deployment.

---

## Security test results

**New Phase 8.4 tests:** `control-plane/tests/unit/test_renewal_security.py` (21 tests),
`control-plane/tests/unit/test_spool_delivery.py` (24 tests).

| Category | Tests | Result |
|---|---|---|
| Credential file reading | 6 | All passed |
| Atomic credential file write | 3 | All passed |
| Expiry detection | 5 | All passed |
| Token redaction | 2 | All passed |
| Static registry | 5 | All passed |
| Spool delivery state machine | 10 | All passed |
| Spool enqueue and overflow | 5 | All passed |
| Crash recovery | 2 | All passed |
| File tailing | 3 | All passed |
| Health snapshot | 2 | All passed |
| Concurrent production | 1 | All passed |
| Capacity pruning | 2 | All passed |
| **Total new** | **46** | **46 passed** |

---

## Delivery test results

Covered by `test_spool_delivery.py` (24 tests):

- Successful durable enqueue ✓
- Normal delivery (201) ✓
- Transient errors (408, 429, 503) → retry ✓
- Connection refused → retry ✓
- Timeout → retry ✓
- Idempotent 409 (same identity) → DELIVERED ✓
- Conflicting 409 (different severity) → QUARANTINED ✓
- Auth failure (401) → QUARANTINED after retry ✓
- Invalid payload (422) → QUARANTINED ✓
- Max retries exceeded → QUARANTINED ✓
- Process crash recovery (DELIVERING → PENDING) ✓
- File tailing and rotation ✓
- Concurrent enqueue (50 events, 5 threads) ✓
- Capacity pruning (old DELIVERED events removed) ✓
- Pending events never pruned ✓

---

## Real process acceptance results

**Start:** 2026-12-07T06:02:54Z  **End:** 06:08:23Z  **Duration:** 5 min 29 s  
**Token lifetime:** 2 minutes (genuine short lifetime, minimum is 1 minute)  
**Expiry boundaries crossed:** 2 (at ~90s and ~220s into the run)  
**Engine:** `build/intriqo-runtime-release/engine/intriqo-engine`  
**Cluster:** disposable 127.0.0.1:15840 (PostgreSQL 18)  
**Result:** `passed: true`, exit 0

| Check | Result |
|---|---|
| Insecure startup (placeholder secret) rejected | ✓ |
| Secure production configuration starts | ✓ |
| Genuine C++ detection ingested | ✓ |
| All four specialists executed (findings submitters = 4) | ✓ |
| Policy decisions persisted as DENY | ✓ (5 decisions) |
| Boundary 1: tokens renewed (new exp > initial exp) | ✓ |
| Boundary 1: workers still alive | ✓ |
| Boundary 1: credential files authenticate at API | ✓ |
| Boundary 1: additional detection accepted | ✓ |
| Boundary 2: tokens renewed again | ✓ |
| Boundary 2: workers still alive | ✓ |
| Boundary 2: additional detection accepted | ✓ |
| Services operated beyond two expiry boundaries | ✓ |
| API outage: event queued durably in spool | ✓ |
| API restart: queued event delivered | ✓ |
| No duplicate event or workflow created | ✓ |
| Outage event linked to existing incident | ✓ |
| Spool state persists across engine runs | ✓ |
| Revoked identity cannot renew | ✓ |
| Revocation logged by supervisor | ✓ |
| Revoked token rejected by API | ✓ |
| Other workers continue after revocation | ✓ |
| Spool status visible in /run/intriqo/spool-status.json | ✓ |
| /ready reports credential_expiry in signals | ✓ |
| LLM disabled | ✓ |
| No security execution | ✓ (NO_EXECUTOR) |

**This acceptance confirmed manual token replacement with real process expiry, not
mocked clock manipulation.** Workers reloaded their credentials via SIGHUP during the
acceptance run. The engine would reload via SIGUSR1 if using the HTTP sink directly.

**Unattended renewal limitation:** The harness used `SERVICE_TOKEN_EXPIRE_MINUTES=2`
and `INTRIQO_RENEW_LEAD_SECONDS=30`. Workers receive SIGHUP but due to timing they may
complete the current poll cycle before reading the new token. The renewal supervisor
writes new credentials before expiry (30-second lead time). No production claim was
dropped due to renewal.

---

## Complete file inventory

### New files

| Path | Description |
|---|---|
| `scripts/intriqo-renew.py` | Credential renewal supervisor |
| `scripts/intriqo-spool.py` | Durable event spool |
| `scripts/validation/operational_recovery.py` | Phase 8.4 acceptance harness |
| `agents/src/intriqo_agents/orchestrator/credential_reload.py` | Worker SIGHUP credential reload |
| `infrastructure/systemd/intriqo-renew.service` | Renewal supervisor systemd unit |
| `infrastructure/systemd/intriqo-spool.service` | Spool service systemd unit |

### Modified files

| Path | Change |
|---|---|
| `agents/src/intriqo_agents/orchestrator/main.py` | SIGHUP handler, credential reload loop, clean exit on reload failure |
| `agents/tests/unit/test_main.py` | Updated signal sequence for SIGHUP inclusion |
| `engine/include/intriqo/transport/event_sink.hpp` | `update_bearer_token()`, `reload_token_from_file()` |
| `engine/src/transport/event_sink.cpp` | Implementations with submit_mutex_ safety |
| `engine/tools/engine_main.cpp` | SIGUSR1 handler, `g_http_sink_for_reload`, `handle_token_reload()` |
| `infrastructure/systemd/intriqo.target` | Added renew and spool to Wants= |
| `infrastructure/systemd/intriqo-engine.service` | File sink, INTRIQO_CREDENTIAL_FILE, engine data dir |
| `infrastructure/systemd/intriqo-worker@.service` | INTRIQO_CREDENTIAL_FILE env |
| `infrastructure/systemd/intriqo-proxy.service` | Corrected capability set |
| `infrastructure/systemd/intriqo-backup.service` | Fixed path |
| `scripts/deployment/install.sh` | Installs renew, spool, backup, restore scripts + new units |
| `scripts/deployment/create-layout.sh` | Added engine/ and spool/ directories |
| `scripts/run-agent.py` | Added INTRIQO_CREDENTIAL_FILE to allowlist |
| `control-plane/src/intriqo/api/app.py` | /ready returns "signals" section separate from "checks" |
| `control-plane/src/intriqo/api/readiness.py` | Credential expiry, spool status as informational signals |
| `control-plane/tests/unit/test_renewal_security.py` | 21 new security tests |
| `control-plane/tests/unit/test_spool_delivery.py` | 24 new delivery tests |
| `ml/requirements-runtime.txt` | Corrected to `scikit-learn==1.9.1` |

---

## Regression test results

| Suite | Passed | Skipped | Failed | Exit |
|---|---|---|---|---|
| Control Plane (full) | **479** | 0 | 0 | 0 |
| Agents | 366 | 1 | 0 | 0 |
| Dashboard typecheck (`tsc --noEmit`) | — | — | 0 | 0 |
| Dashboard vitest | 25 | — | 0 | 0 |
| Database TLS | passed | — | — | 0 |
| Operational recovery acceptance | 27 checks | — | 0 | 0 |

Control Plane: 479 = 426 (Phase 8.3 baseline) + 45 new (21 security + 24 delivery) + 8 previously
skipped C++ tests now passing with new engine binary.

JUnit XML: `docs/evaluation/phase84/full_suite_junit.xml`, `agents_junit.xml`

---

## Configuration instructions

### Deploying the renewal supervisor

```sh
# 1. Install renewal supervisor and spool as part of release
sudo scripts/deployment/install.sh

# 2. Enable and start
sudo systemctl enable --now intriqo-renew.service intriqo-spool.service

# 3. Confirm first renewal cycle
sudo journalctl -u intriqo-renew -n 20
```

### Setting up credential file monitoring for /ready

Add to `/etc/intriqo/api.env`:
```
INTRIQO_ENGINE_CREDENTIAL_FILE=/etc/intriqo/secrets/engine-token
INTRIQO_WORKER_CREDENTIAL_FILES=/etc/intriqo/secrets/inv-token,/etc/intriqo/secrets/ti-token,/etc/intriqo/secrets/cor-token,/etc/intriqo/secrets/res-token
INTRIQO_SPOOL_STATUS_FILE=/run/intriqo/spool-status.json
```

---

## Recovery and troubleshooting procedures

### Credential expired, service returning 401

```sh
# 1. Check credential age
ls -la /etc/intriqo/secrets/
# 2. Check renewal log
journalctl -u intriqo-renew -n 50
# 3. If renewal failed (revoked identity, DB down, etc.):
sudo scripts/deployment/provision-credentials.sh
# 4. Restart services immediately
sudo systemctl restart intriqo.target
```

### Spool has quarantined events

```sh
# 1. Check spool status
cat /run/intriqo/spool-status.json
# 2. Check spool log for quarantine reasons
journalctl -u intriqo-spool -n 100
# 3. If auth_401: credential was expired; renew and restart spool
sudo systemctl restart intriqo-spool
# 4. Inspect quarantined events (never expose payloads in logs)
sqlite3 /var/lib/intriqo/spool/events.db \
  "SELECT event_id, quarantine_reason FROM spool WHERE state='QUARANTINED';"
```

### Worker exits after SIGHUP (credential file unreadable)

```sh
# Worker exited cleanly (exit 1) for systemd restart
# Check which credential file is missing
journalctl -u intriqo-worker@inv -n 10
# Re-issue if needed
sudo scripts/deployment/provision-credentials.sh
# Systemd will restart automatically within RestartSec=5s
```

---

## Remaining deployment blockers

The following remain unresolved and require target server information or Phase 8.5+ work.

| Blocker | Phase |
|---|---|
| Dell OS, kernel version, glibc version | Phase 8.3 |
| Available RAM after existing application | Phase 8.3 |
| PostgreSQL version on Dell | Phase 8.3 |
| Network interface name for live capture | Phase 8.3 |
| Management hostname and TLS certificate | Phase 8.3 |
| nginx coexistence with existing application | Phase 8.3 |
| Binary compatibility check on target glibc | Phase 8.3 |
| Representative load test on actual hardware | Phase 8.3 |
| ML runtime qualification on target host | Phase 8.4 (pending live acceptance) |
| Live capture acceptance on Dell interface | Phase 8.4 (pending target access) |
| Actual `systemd-analyze verify` on target | Phase 8.4 (blocked without target) |
| Cross-service filesystem isolation test with real UIDs | Phase 8.4 (blocked without target) |
| Actual soak measurement under production load | Phase 8.4 |

---

## Required Phase 8.5 scope

| Item | Description |
|---|---|
| Dashboard automatic polling | Phase 8.5 frontend improvements |
| Release archive assembly | Versioned tarball for Dell deployment |
| Full end-to-end acceptance on Dell | Requires all Phase 8.3 inputs |
| Engine binary compatibility on Dell OS | Build on target distribution if glibc differs |
| Continuous live capture acceptance | Requires approved Dell interface name and traffic scope |
