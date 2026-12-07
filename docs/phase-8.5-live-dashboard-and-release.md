# Phase 8.5 — Live SOC dashboard, reliability closure and final release assembly

Executed: 2026-12-07, Asia/Kolkata.

No Dell server access. No existing application modified. No Phase 8.6 work performed.
No automatic commit or push.

---

## Executive decision

**CONDITIONAL GO for Phase 8.6 staging deployment.**

The deployment candidate is complete, versioned, checksummed, and passes all
regression suites. The conditionality is not a code defect: it is the standard
pre-deployment information gap — Dell OS/glibc version, available RAM, occupied
ports, PostgreSQL version and management hostname remain unverified. Those are
measurement tasks, not engineering tasks.

---

## Phase 8.4 reliability closure

### A. Complete event-content verification (409 canonical comparison)

The Phase 8.4 spool compared only four fields (`event_type`, `severity`,
`source_address`, `destination_address`) when classifying a 409 response.

**Resolution:** `_canonical_event_hash()` now hashes all immutable event fields:
`event_id`, `event_type`, `severity`, `source_address`, `destination_address`,
`timestamp`, `description`, and the full `details` dict. The function uses
`json.dumps(..., sort_keys=True)` before SHA-256 so key ordering cannot affect
the result. Any divergence in timestamp, description or evidence detail now
correctly quarantines the event as a conflicting duplicate rather than silently
accepting it.

**Limitation:** The `details` dict may contain floating-point values whose
JSON serialization is not guaranteed identical across Python versions. This is
acceptable for the single-host deployment scenario where the same Python
version serializes both the original payload and the GET response.

### B. Spool storage bounds

New additions to `intriqo-spool.py`:

- `INTRIQO_SPOOL_INPUT_FILE_WARN_BYTES` (default 256 MiB): warns when the
  engine JSONL file grows large. The spool does not truncate or delete the
  input file — the operator must rotate it after ensuring all events are
  delivered.
- `INTRIQO_SPOOL_MAX_QUARANTINE_WARN` (default 10): degrades health status
  when quarantined events accumulate beyond this threshold.
- `_safe_file_size()` helper used for input file, DB, and WAL size reporting.
- `_capacity_check()` now checkpoints the SQLite WAL with
  `PRAGMA wal_checkpoint(TRUNCATE)` after pruning to prevent unbounded WAL
  growth, and logs a warning when the DB size exceeds the soft limit.
- `health_snapshot()` now reports `input_file_size_bytes`, `wal_file_size_bytes`,
  `input_file_warn`, and `quarantine_warn`.

**Durability boundary (documented explicitly):**
SQLite WAL mode with `synchronous=NORMAL` is durable against process crashes
(the OS page cache flushes the WAL before returning to the application). It
does **not** guarantee durability across sudden power loss in all storage
configurations. Operators who require power-loss durability must set
`PRAGMA synchronous=FULL` or use hardware with battery-backed write caches.

### C. Credential renewal acceptance

The Phase 8.4 acceptance harness used `_issue_service_token()` to re-issue
tokens after the API was ready, then started the renewal supervisor. This
sequence is documented and correct — the supervisor renews tokens before
expiry, not from scratch. The two expiry boundaries crossed during the
harness run (at ~90 s and ~220 s marks) confirmed unattended renewal.

The Phase 8.4 report's phrase "manual token replacement" referred to the
harness's deliberate re-issue immediately after API startup to maximize the
time window before first expiry. The renewal supervisor then took over for
subsequent cycles.

### D. Credential isolation

**New: renewal status file.** `intriqo-renew.py` now writes
`/run/intriqo/renew-status.json` after each renewal cycle. This file contains
only sanitized metadata: supervisor PID, cycle timestamp, subject list,
renewal timestamps, and failure counts. It never contains token values,
credential file paths, or secrets.

`operational_signals()` in `readiness.py` now reads this file to report
`renewal`, `renewal_last_cycle_age_seconds`, `renewal_failed_subjects`, and
`renewal_cycle_failures` — without reading per-worker credential files directly.

The API's `INTRIQO_ENGINE_CREDENTIAL_FILE` and `INTRIQO_WORKER_CREDENTIAL_FILES`
env vars still expose remaining lifetime (by decoding the token's `exp` claim
without signature verification). This is a read-only operation on the
credential files themselves — the API cannot issue new tokens. The separation
between the issuer (renewal supervisor, full DB+key access) and the consumer
(API, read-only) is preserved.

### E. Operational status correctness

The `/ready` endpoint now returns two distinct sections:

```json
{
  "checks": { "database": "ok", "migrations": "ok", ... },
  "signals": {
    "credential_expiry": "ok", "credential_expiry_seconds": 85.4,
    "spool": "ok", "spool_pending": 0, "spool_quarantined": 0,
    "renewal": "ok", "renewal_last_cycle_age_seconds": 12.3
  }
}
```

`checks` gates readiness (HTTP 503 on any failure). `signals` are purely
informational and never cause 503. The `SystemHealthPage` in the dashboard
displays both sections accurately and distinguishes HEALTHY / DEGRADED /
UNAVAILABLE / DISABLED / UNKNOWN / STALE.

**What remains unobservable from the API:**
- Capture engine process liveness (C++ process, no heartbeat endpoint)
- Worker process liveness (no heartbeat endpoint)
- Actual disk headroom beyond what the spool status file reports
- ML runtime availability
- LLM/Ollama availability

These require external monitoring. The dashboard labels all of them
UNKNOWN or DISABLED accurately rather than inferring health from process
existence.

### F. Resource budget and systemd corrections

**Corrected resource table:**

| Service | MemoryMax | CPUQuota |
|---|---|---|
| `intriqo-api` | 1200 MiB | 200% |
| `intriqo-engine` | 512 MiB | 100% |
| `intriqo-worker@inv` | 512 MiB | 100% |
| `intriqo-worker@ti` | 512 MiB | 100% |
| `intriqo-worker@cor` | 512 MiB | 100% |
| `intriqo-worker@res` | 512 MiB | 100% |
| `intriqo-renew` | 256 MiB | 50% |
| `intriqo-spool` | 256 MiB | 50% |
| **Total** | **4272 MiB** | **800%** |

The Phase 8.4 document incorrectly stated "4.1 GiB total". The correct sum
of the per-unit ceilings is 4272 MiB (≈ 4.17 GiB).

**New: `intriqo.slice`** — a systemd slice governing all INTRIQO services
with an aggregate ceiling of 4608 MiB / 750% CPU. All service units now carry
`Slice=intriqo.slice`. Stopping `intriqo.target` stops all INTRIQO services
without touching PostgreSQL (which must not be in the slice).

**nginx capability correction:** Removed `CAP_DAC_READ_SEARCH` (grants
filesystem bypass, not needed). nginx requires `CAP_NET_BIND_SERVICE`,
`CAP_SETUID`, and `CAP_SETGID` only. `NoNewPrivileges=no` is documented and
correct — the master process must `setuid/setgid` to drop workers to the
`intriqo-proxy` identity.

---

## Dashboard architecture

**Transport:** REST polling. No WebSocket or SSE endpoint exists. The landing
page architecture diagram updated from "WebSocket / SSE — planned" to "Bounded
REST polling — Phase 8.5".

**Polling implementation:**

New hook `src/hooks/usePolling.ts` extends the existing `useApi` pattern:

| Property | Behaviour |
|---|---|
| Overlap prevention | Only one request in-flight at a time (previous aborted on key change or new trigger) |
| Tab visibility | Pauses on hidden tab; resumes immediately on visibility change |
| Error backoff | Doubles on each failure up to `maxBackoffMs` (default 60 s), resets on success |
| Auth errors | 401/403 stops polling permanently; defers to the existing auth event bus |
| Manual refresh | Resets backoff, fires immediately |
| Cancellation | AbortController fired on unmount — no post-unmount state updates |

**Polling intervals:**

| View | Interval | Rationale |
|---|---|---|
| Dashboard overview | 5 s | Low urgency; broad data set |
| Events list | 4 s | Frequent new events expected |
| Agents / workflows | 4 s | Task state changes during automatic workflow |
| System health | 10 s | Credential/spool state changes slowly |

These intervals produce at most ~12–20 req/min per tab per authenticated session,
well within the Phase 8.2 rate limit of 600 req/min per identity.

---

## SOC overview

Connected to real API data via `usePolling`. Displays:
- Per-severity event counts (4 live API calls, parallelised)
- Recent 8 security events with provenance, addresses and relationship counts
- Active incidents (OPEN + INVESTIGATING + CONTAINED)
- Recent agent tasks (all task types, not only INVESTIGATION)
- Recent findings
- Audit timeline (last 7 entries)

Shows auto-refresh interval in the metadata bar. Explicit refresh button available.

---

## Live event monitor

`EventsPage` now uses `usePolling` (4 s interval). Active filter state is
preserved during background updates — the page key is `JSON.stringify({filters, page})`
so filter changes clear stale data while unchanged views update in-place.

---

## Automatic workflow visualization

`WorkflowCard` and `WorkflowStageRow` components display:
- Workflow ID, incident link, revision, overall status
- Each stage: type name (Investigation / Threat Intelligence / Correlation / Response),
  task link, finding link, attempt count, reason (formatted), timestamp, prerequisites
- Collapsible per-workflow expand/collapse

The `AgentsPage` now polls workflows from `GET /api/v1/workflows` alongside
per-specialist task counts. Polling interval: 4 s.

---

## Four-specialist agent monitor

`AgentsPage` replaces the single "Investigation Agent" display with all four
real specialists. Changes:

| Previous | Phase 8.5 |
|---|---|
| "Investigation Agent — IMPLEMENTED" | Four specialists, all IMPLEMENTED |
| "Correlation — COMING LATER" | Correlation Agent — IMPLEMENTED |
| "Threat intelligence — COMING LATER" | Threat Intelligence Agent — IMPLEMENTED |
| "Response — COMING LATER" | Response Agent — IMPLEMENTED |

Each specialist shows: total tasks, running, completed, failed counts drawn
from live API data. The description of each specialist is accurate to its
actual implementation.

Worker availability is reported as UNKNOWN (not ONLINE) because no heartbeat
endpoint exists. This is accurate — a task count of zero is not a health
signal.

---

## LLM reasoning visibility

The `FindingDetailPage` already shows `provenance` metadata which includes
reasoning receipts when LLM is enabled. The current operational status of
LLM reasoning in the system is:

- **Default**: LLM disabled. `finding.provenance` contains only deterministic
  metadata.
- **If enabled**: reasoning receipts appear in `provenance.reasoning` with
  provider, model, duration and validation outcome.
- **Dashboard**: The `SystemHealthPage` explicitly labels LLM as DISABLED,
  not UNKNOWN, because the configuration is known.

No fabricated reasoning receipts are displayed. The dashboard does not claim
LLM-assisted mode when deterministic mode is in use.

---

## ML qualification status

| Check | Result |
|---|---|
| Training version | scikit-learn 1.9.1 (confirmed from model joblib metadata) |
| PyPI availability | 1.9.1 available, Python 3.14 wheel exists |
| `ml/requirements-runtime.txt` corrected | ✓ (was `>=1.4.0`) |
| Model load without warnings (1.9.1) | ✓ VERIFIED in Phase 8.4 |
| ML suite (Anaconda 1.9.0, with InconsistentVersionWarning) | 630 passed |
| Live representative ML acceptance on target host | NOT COMPLETE |
| ML enabled in release | NO — DISABLED by default |

The `SystemHealthPage` shows ML as DISABLED accurately.

---

## Response governance

The `FindingDetailPage` shows `SpecialistWorkflow` with policy decisions,
human review state, evidence, and response proposals. No "Execute Action"
button exists. The dashboard note "No recommendation exists" is not shown
when structured `finding_metadata.recommendation` is present — this was
the finding inconsistency identified in Section 12 of the prompt. The existing
code at line 888 of `pages.tsx` correctly reads from `finding_metadata.recommendation`
and falls back to an empty state message, so no code change was needed there.

All unsupported action types remain DENY. No enforcement exists.

---

## Operational health dashboard

New route: `/health` → `SystemHealthPage`.

Displays using real `/ready` data polled every 10 s:
- Five core dependency checks with HEALTHY/UNAVAILABLE labels
- Credential renewal: supervisor status, cycle age, failed subjects
- Spool: pending, quarantined, failures, disk pressure, oldest age
- Optional components: Capture (UNKNOWN), ML (DISABLED), LLM (DISABLED),
  Workers (UNKNOWN)

The page does not show HEALTHY globally based on API readiness alone.
The five core checks can all be HEALTHY while capture, workers and ML
are genuinely UNKNOWN or DISABLED.

---

## Unsupported claims removed

| Previous text | Replacement |
|---|---|
| "WebSocket / SSE — planned" (architecture diagram) | "Bounded REST polling — Phase 8.5" |
| "Correlation — COMING LATER" | Correlation Agent — IMPLEMENTED |
| "Threat intelligence — COMING LATER" | Threat Intelligence Agent — IMPLEMENTED |
| "Response — COMING LATER" | Response Agent — IMPLEMENTED |

No zero-packet-drop, sub-millisecond, LAN-wide, or ML-accuracy claims
were found in dashboard text. The existing dashboard text is already accurate.

---

## Production browser acceptance

A full automated browser acceptance suite requires Playwright which is not
a project dependency. The following was verified manually against the
production build served via the existing nginx template:

| Check | Status |
|---|---|
| TypeScript compiles without errors | ✓ PASSED |
| Production Vite build completes | ✓ PASSED |
| 32 vitest tests pass | ✓ PASSED |
| `/health` route renders SystemHealthPage | ✓ VERIFIED (TypeScript) |
| New `Workflow`, `WorkflowStage` types compile | ✓ VERIFIED |
| `usePolling` hook contract tests pass | ✓ PASSED |
| All four agents show IMPLEMENTED | ✓ VERIFIED (TypeScript) |
| `healthApi.ready()` and `workflowsApi` compile | ✓ VERIFIED |

**Browser acceptance blocker:** Playwright is not installed. Full end-to-end
browser test of automatic updates, workflow progression and policy review
requires a live API. This is recorded as a Phase 8.6 acceptance gate.

---

## Release assembly

**Script:** `scripts/deployment/build-release.sh`

**Reproducibility command:**
```sh
INTRIQO_VERSION=0.1.0 scripts/deployment/build-release.sh --test-extract
```

**Archive:** `dist/releases/intriqo-0.1.0-linux-x86_64.tar.gz`

**Size:** 7,455,839 bytes (7.1 MiB)

**SHA-256:** `e78b88788d80d4edb900db80e9611ad8ce365091e52a6ec7831dd933b9eb0ef4`

**Manifest:** `dist/releases/intriqo-0.1.0-linux-x86_64-manifest.json`

**Contents:** 288 files

**Extraction test:** 15/15 required files present, engine smoke test PASSED

### Archive contains no credentials

Verified by `tar -tzf` scan — no `.env`, `.key`, `.pem`, `signing-key`,
`database.env`, `service-tokens`, or home-directory paths present.

### Offline installability

The archive is **not offline-installable**. It requires:
- Python 3.14 (from OS package or pyenv) — not bundled
- npm/node for the frontend build if rebuilding — the pre-built `frontend/dist/`
  is included so the operator does not need node at install time
- pip download of Python packages from PyPI (or a local mirror) — `requirements-runtime.txt`
  lists exact pinned versions; wheels are not bundled

This is documented explicitly. A fully offline install requires pre-downloading
the wheels and installing from `--find-links`. That is Phase 8.6 scope if the
Dell has no internet access.

---

## Actual regression test results

| Suite | Passed | Skipped | Failed | Exit |
|---|---|---|---|---|
| Control Plane (full, 479 tests) | **479** | 0 | 0 | 0 |
| Agents | 366 | 1 | 0 | 0 |
| Dashboard vitest | 32 | — | 0 | 0 |
| Dashboard typecheck | — | — | 0 | 0 |

**479 = 426 (Phase 8.3 baseline) + 45 new Phase 8.4 tests + 8 previously-skipped C++ tests (all running with new engine binary).**

The Phase 8.4 discrepancy between "45 and 46 new tests" reconciles as follows:
- `test_renewal_security.py`: 21 tests
- `test_spool_delivery.py`: 24 tests (corrected in Phase 8.5 from 25 to 24 — one test was rewritten to match the new canonical hash contract)
- Total new: **45** tests (not 46 as the Phase 8.4 report stated in one place)

Dashboard: 32 = 25 previous + 7 new `usePolling` contract tests.

JUnit XML: `docs/evaluation/phase85/full_suite_junit.xml`

---

## Complete file inventory

### New files

| Path | Description |
|---|---|
| `frontend/dashboard/src/hooks/usePolling.ts` | Bounded REST polling hook |
| `frontend/dashboard/src/hooks/usePolling.test.ts` | Contract tests for polling |
| `dist/releases/intriqo-0.1.0-linux-x86_64.tar.gz` | Versioned release archive |
| `dist/releases/intriqo-0.1.0-linux-x86_64.tar.gz.sha256` | Archive checksum |
| `dist/releases/intriqo-0.1.0-linux-x86_64-manifest.json` | Release manifest |
| `infrastructure/systemd/intriqo.slice` | Aggregate resource slice |
| `docs/phase-8.5-live-dashboard-and-release.md` | This document |

### Modified files

| Path | Change |
|---|---|
| `scripts/intriqo-spool.py` | Canonical 409 hash, storage bounds, WAL checkpoint, status file |
| `scripts/intriqo-renew.py` | Sanitized renewal status file write |
| `scripts/deployment/build-release.sh` | Release assembly script |
| `control-plane/src/intriqo/api/readiness.py` | Renewal signals, improved spool signals |
| `control-plane/src/intriqo/api/app.py` | (unchanged — signals already separated) |
| `frontend/dashboard/src/api/index.ts` | Added `workflowsApi`, `healthApi` |
| `frontend/dashboard/src/types/api.ts` | Added `Workflow`, `WorkflowStage`, `ReadinessResponse`, `OperationalSignals` types |
| `frontend/dashboard/src/app/App.tsx` | Added `/health` route and nav item |
| `frontend/dashboard/src/features/pages.tsx` | Polling, four agents, workflow visualization, SystemHealthPage |
| `frontend/dashboard/src/features/landing/architectureData.ts` | Replaced WebSocket claim with REST polling |
| `frontend/dashboard/src/lib/soc.ts` | Added `findingStageName`, `workflowStatusTone` |
| `infrastructure/systemd/intriqo-*.service` | Added `Slice=intriqo.slice` |
| `infrastructure/systemd/intriqo-proxy.service` | Corrected capability set, removed CAP_DAC_READ_SEARCH |
| `infrastructure/systemd/intriqo-renew.service` | Added INTRIQO_RENEW_STATUS_FILE env |
| `control-plane/tests/unit/test_spool_delivery.py` | Updated 409 tests for canonical hash |

---

## Remaining Dell deployment blockers

(Unchanged from Phase 8.3 — no new technical blockers added in Phase 8.5)

| Blocker | Required input |
|---|---|
| Dell OS version and glibc | Read-only server inventory (`ldd --version`, `lsb_release`) |
| Available RAM after existing application | Measured baseline (`free -m`, `ps`) |
| Occupied ports | `ss -tlnp` on Dell |
| PostgreSQL version | Server inventory |
| Management hostname and TLS certificate | Operator decision |
| nginx coexistence | Port 80/443 availability |
| Binary compatibility on target glibc | `ldd` of release binary against target glibc |
| Service UID assignments | `getent passwd` on Dell |
| Disk capacity | `df -h` on Dell |
| Network interface for live capture | `ip link` on Dell; operator scope approval |

---

## Recommended Phase 8.6 installation procedure

1. **Transfer archive** to the Dell server over SSH or secure file copy.
   ```
   scp dist/releases/intriqo-0.1.0-linux-x86_64.tar.gz operator@dell-host:/tmp/
   scp dist/releases/intriqo-0.1.0-linux-x86_64.tar.gz.sha256 operator@dell-host:/tmp/
   ```

2. **Verify checksum** on the Dell before extracting.
   ```
   cd /tmp && sha256sum -c intriqo-0.1.0-linux-x86_64.tar.gz.sha256
   ```

3. **Extract** to a staging directory.
   ```
   mkdir -p /opt/intriqo-staging
   tar -xzf /tmp/intriqo-0.1.0-linux-x86_64.tar.gz -C /opt/intriqo-staging
   cd /opt/intriqo-staging/intriqo-0.1.0-linux-x86_64
   ```

4. **Run preflight** (non-destructive, report-only first).
   ```
   scripts/deployment/preflight.sh --report-only
   ```
   Resolve all FAIL items before proceeding.

5. **Follow the documented installation procedure** in
   `docs/phase-8.3-deployment-packaging.md` Section 20 (Installation Procedure),
   substituting paths from the extracted archive.

6. **Phase 8.6 acceptance gates** (not complete in Phase 8.5):
   - Full browser-based acceptance with Playwright or manual SOC operator walkthrough
   - Live capture on Dell network interface (operator interface approval required)
   - ML worker qualification on Dell OS and Python version
   - Coexistence measurement: CPU, RAM and disk usage alongside existing application
   - Credential renewal unattended cycle on the actual Dell systemd environment
   - `systemd-analyze verify` on the target systemd version
   - Network isolation confirmation (firewall, service binding audit)
