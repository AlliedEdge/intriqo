# Intriqo Phase 1 validation

**Decision scope** — The Compose runtime changes address H1 and H2 from the independent RC6 audit. This phase covers local deterministic delivery, operational health and investigation recovery. The release workflow, public download path, native credential isolation and native teardown findings (H3 through H6) remain open. Stable publication retains the audit's NO-GO decision.

## Root causes and fixes

| Finding | RC6 cause | Phase 1 change |
|---|---|---|
| H1 — Event delivery | The tailer ignored enqueue failures and committed the end of the batch. Rotation checked the old EOF, then renamed and created the active file with truncation. Recovery could lose a late append or use the old offset on a new file. Transient failures could exhaust retries and enter quarantine. | SQLite commits acceptance and each inode's checkpoint together. Backpressure retains unprocessed bytes. Rotation drains both retired and active paths and deletion requires a fully drained inode with no outstanding writer. Worker restart restores interrupted deliveries. Network, downstream and credential failures retry indefinitely with capped backoff. The API replies after commit, and replay validates a 409 against the stored immutable event. |
| H2 — Health and readiness | Compose could accept a running container without a successful capture activation. Spool and ML probes relied on age or a persisted status marker. The API's readiness covered PostgreSQL and application dependencies. | Capture readiness checks engine activation and the engine's packet socket. Fresh spool, investigation and ML status is required. API process liveness, API dependency readiness and aggregate monitoring status have separate endpoints. A stale or failed component degrades aggregate status. ML joins the aggregate only when the profile is required. |
| Investigation recovery | The poller's shutdown signal also cancelled active execution, creating an avoidable terminal failure. | Graceful shutdown drains the active claim and stops taking new work. Forced interruption leaves a persisted lease for normal expiry and retry. Existing terminal outcomes and finding lease checks still apply. |

Event delivery is **at least once** from the complete, retained handoff record through PostgreSQL, with idempotency by event ID. A valid retry can make multiple HTTP requests. Finite storage, loss before a complete handoff record, media failure and files already deleted by RC6 are outside that guarantee. ML feature inference and advisory transport retain their prior delivery behavior. See [runtime guarantees and recovery](runtime-reliability.md).

## Before and after

| Fault | Before | After |
|---|---|---|
| Capacity limit of one, then worker restart | The reader reported two records and advanced to byte 38 of 38. Only `one` was stored. Freeing capacity recovered zero records. | Cursor held at byte 19. After restart and capacity recovery, SQLite contained both `one` and `two`. |
| Append between the end-of-file check and rename | SQLite contained `first` and `current`. `late` was left in the retired file. | SQLite contained `first`, `late` and `current` in read order after reopening. Separate tests covered a writer still holding the old inode and interruption before creation of the next active file. |
| Invalid interface and repeated sensor exit | `up --wait` returned 0. The sensor restarted six times while `/ready` returned ready. | Invalid interface and invalid capture filter each returned a nonzero startup result. The test observed repeated restarts, API readiness and degraded aggregate monitoring, followed by recovery on valid configuration. |
| Investigation interruption | Prior audit captured a shutdown-induced terminal cancellation. | The stop-drain regression leaves unclaimed work for the next poller. In Compose a disposable claimant exited with a live lease. After the test advanced the lease expiry, the restarted worker completed all four test investigations. |

The capacity and rotation regressions both failed against the original spool source and passed against the patched source. Original spool SHA-256 was `691a9f011952c2ebea4522da9f51517d61ea80f6b0ec949a4d114f9408101ab0`, matching the RC6 worker source recorded in the independent audit. The invalid-interface baseline used the extracted RC6 Compose bundle.

## Verification environment

Ubuntu 26.04.1 amd64, Linux 7.0.0-56-generic, Docker Engine 29.10.2, Compose 5.8.1 and isolated project data. Core smoke started fresh local images with pulls disabled and ML disabled. Fault testing enabled ML using byte-identical copies of the frozen controlled-v2 files. The test spool held one outstanding event and used a 2 KiB rotation threshold to exercise boundary conditions with a small input. The investigation expiry test advanced the persisted expiry in the disposable database instead of waiting for the default five-minute lease.

## Regression results

| Check | Result |
|---|---|
| Control-plane unit tests plus health, events and task claim integrations | 206 passed |
| Investigation and other agent unit tests | 367 passed and 6 subtests passed |
| ML worker and transport unit tests | 27 passed |
| Frontend tests | 32 passed |
| Core-only Compose smoke | Passed on fresh volumes and again after service recreation |
| Compose fault injection | Passed for constrained capacity, database and worker interruption, replay, investigation recovery, stale worker status and sensor startup failures |
| ML ingestion credential check | Making the test token unreadable degraded aggregate monitoring while the ML process remained alive. Restoring permissions returned aggregate health to ready. |

The PostgreSQL interruption case appended eight complete JSONL records representing four unique IDs. With PostgreSQL stopped, SQLite accepted one record and the spool reported unread input and backpressure. After a spool SIGKILL and database restart, PostgreSQL contained one row per expected ID. The test then returned those four queue entries to the ambiguous `DELIVERING` state to simulate losing their local acknowledgements after commit. All four verified against the existing PostgreSQL records and the four ingestion audit entries remained unique. Investigation task counts were checked for the same four IDs. A retired JSONL segment was observed in the fault-testing project. The controlled concurrent-append regression separately verified the identities across the rename race.

```text
21c59967-af70-42fb-bf10-078a59f76719
60064ec5-b143-49f3-8688-185205681a88
6b94617b-a33e-4681-9ab0-7baba0d80510
a00592ff-aeee-4d5f-be00-1325773167e0
```

The invalid-filter and invalid-interface runs each observed at least two sensor restarts and returned exit 1 from the bounded Compose startup check. API readiness stayed available while monitoring was degraded. Restoring the sensor configuration cleared the failure. Stopping the investigation worker, spool and enabled ML worker in separate cases made their status stale and degraded aggregate health. Each recovered after restart. Enabling the ML profile while replacing the app exposed an intermediate unhealthy spool state and the first Compose wait returned failure. The test retried after recovery and repeated the run from a stopped stack with volumes retained.

The original RC6 Compose archive, image archive and native package still match their local SHA-256 files. Phase 1 builds used local-only tags. 

## Reproduction

Run the control-plane unit suite and the event, health and claim integrations using an explicit disposable `TEST_DATABASE_URL`. Run `deploy/compose/smoke.py --url http://127.0.0.1:PORT --project PROJECT` against a fresh project before initialization. The smoke check covers setup, authorization, installed health navigation, live loopback capture, event ingestion, service recreation and session persistence.

Run the fault test against an isolated project whose name starts with `iqphase`. Set `INTRIQO_CONFIG` to the project's own generated configuration. Use `INTRIQO_SPOOL_MAX_EVENTS=1` and `INTRIQO_SPOOL_INPUT_ROTATE_BYTES=2048` when you start the project. Export `COMPOSE_PROJECT_NAME` and `INTRIQO_PORT` before running `python3 deploy/compose/runtime_test.py`. For the optional ML fault case, also set `COMPOSE_PROFILES=ml`, `INTRIQO_ML_REQUIRED=true`, `INTRIQO_FEATURES=true` and `INTRIQO_MODEL_DIR` for the test project. The test intentionally stops services and changes one test lease.

## Modified files

Paths are relative to the repository root. This list covers Phase 1 changes, including edits to existing RC6 worktree files.

| Area | Files |
|---|---|
| Spool | `scripts/intriqo-spool.py` |
| Control plane | `control-plane/src/intriqo/api/app.py`, `installed_auth.py`, `readiness.py`, `runtime_health.py`, `v1/events.py` under the same API directory |
| Investigation | `agents/src/intriqo_agents/orchestrator/main.py`, `agents/src/intriqo_agents/orchestrator/orchestrator.py` |
| Optional ML health | `ml/src/intriqo_ml/ml_worker.py`, `ml/src/intriqo_ml/ml_transport.py` |
| Compose runtime | `deploy/compose/compose.yaml`, `Engine.Dockerfile`, `runtime.Dockerfile`, `intriqo`, `sensor.sh`, `worker.py`, `ml.sh` under the same Compose directory |
| Installed console | `frontend/dashboard/installed/api.ts`, `frontend/dashboard/installed/main.tsx` |
| Tests | `control-plane/tests/unit/test_spool_delivery.py`, `control-plane/tests/unit/test_runtime_health.py`, `agents/tests/unit/test_main.py`, `ml/tests/unit/test_ml_transport.py`, `deploy/compose/smoke.py`, `deploy/compose/runtime_test.py` |
| Documentation | `docs/self-hosting.md`, `docs/runtime-reliability.md`, `docs/phase-1-runtime-validation.md` |

## Preserved work and remaining limits

The tracked diff and worktree status were empty for the original dashboard source, public assets, public index and Vite configuration, branding, IDS engine and capture contracts. The model copies matched the originals byte for byte. The existing ignored hero media files received no writes in this phase. Hosted asset parity was outside this local validation.

The full ML research suite required `research` imports and the `xgboost` dependency in the host test environment. The two directly relevant runtime suites ran successfully. The Docker fault test used loopback and synthetic records. Physical traffic coverage, power-loss durability, extended saturation and complete disk exhaustion were outside the tested cases. Retired files are preserved on filesystems or under ownership configurations where the spool cannot acquire the necessary read lease. Native package validation, public distribution and release publication are separate phases. All images used local test tags.

