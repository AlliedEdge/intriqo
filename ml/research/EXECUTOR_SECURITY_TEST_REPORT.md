# Executor security test report

The executor tests use real response findings, authenticated FastAPI calls and PostgreSQL transactions. The browser acceptance run uses the current-clock built-in C++ synthetic input, the normal incident and specialist path, and two enrolled administrators. Test data and credentials were confined to the disposable database.

| Condition | Verification |
| --- | --- |
| `HUMAN_APPROVAL` and pending protection | A current trusted deterministic event generated a sandbox proposal. The active test policy returned `HUMAN_APPROVAL` and a pending execution request returned 409. |
| Fresh `ALLOW` | A separate human recorded approval. The executor recomputed policy from the current source and stored one successful summary and receipt. |
| `DENY` | A deterministic event from a source without trusted-ingestion enrollment could not grant the capability. Queue review of the independent legacy proposal left its denial intact. Later enrollment did not retroactively establish trusted ingestion provenance. |
| Unauthorized callers and self-review | A missing credential returned 401. Agent and lower-role execution calls and self-review returned 403. Analysts were excluded from the admin-only queue entries. |
| Modified approval or execution input | An altered decision hash and a mismatched incident ID returned 409. An extra filesystem path field returned 422. |
| Stale approvals | Expiry, changed incident context, policy reactivation and reviewer deactivation blocked execution. The rejected state also blocked execution. |
| Replay and concurrency | Two simultaneous authorized requests yielded one durable receipt and one replay. A different decision on the same acted-on proposal returned 409. The browser run replayed the approved request and recovered the receipt after API restart. |
| Handler failure | The injected handler failure persisted a failed outcome and audit without a summary. An identical replay returned the failed receipt. |
| Audit failure | An injected mandatory audit fault rolled back the summary and receipt. A retry after restoring audit storage succeeded. |
| Bounded wait | A second database session held the task lock. The execution request returned 503 within the test's eight-second deadline without writing a receipt. Release of the lock allowed the still-current action to succeed. |
| Immutability and runtime privileges | The migrated runtime role could insert and read receipts in the end-to-end run. Production readiness required the always-enabled mutation trigger and the absence of update, delete and truncate privileges. |
| Advisory isolation | The isolated CUDA worker published five valid `RESEARCH_ONLY` classifications while the regular event, incident and task counts remained at one, one and four. The sandbox capability used the trusted deterministic primary event. |

The focused final run passed **64 tests** across the new sandbox integration tests, existing policy integration tests and deterministic policy engine tests. The ten sandbox cases include the five stale or rejected review variants. Suite details, fresh-engine and browser evidence are in the [handoff](PHASE_07D_HANDOFF.md).

The first full-stack attempts exercised the expected evidence-age denial because the legacy synthetic source started at a fixed 2023 timestamp. The acceptance harness now uses a native opt-in capture-start timestamp for Phase 7D. The policy expiry and age checks were unchanged. [Stale-fixture run](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07d/demonstration-final.log) · [Final focused suite](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07d/sandbox-final-tests.log) · [Browser run](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07d/final-acceptance/browser.log)
