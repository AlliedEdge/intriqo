# Phase 7D handoff

Intriqo now has a global approval queue and a constrained executor for the single `EXPORT_INCIDENT_SUMMARY` capability. The action creates a redacted report in the existing PostgreSQL sandbox table. It is disabled by default. The executor requires a separate administrator request and recomputes authorization from the current deterministic evidence and the bound human review.

- [Constrained executor architecture](CONSTRAINED_EXECUTOR_ARCHITECTURE.md)
- [Approval workflow and reviewer authorization](APPROVAL_WORKFLOW_REPORT.md)
- [Security test coverage](EXECUTOR_SECURITY_TEST_REPORT.md)
- [Updated architecture audit](FINAL_ARCHITECTURE_AUDIT.md)
- [Reproducible FYP guide](FYP_DEMONSTRATION_GUIDE.md)

## Startup and demonstration

Use the documented `--sandbox-execution` acceptance invocation on a disposable stack. It applies Alembic `0012` and grants the test runtime role read and insert access to the append-only receipt table. Deployments using a pre-existing restricted PostgreSQL role must reapply the reviewed [role grants](../../infrastructure/postgres/runtime-role.sql) after migration. The normal launcher still uses the existing services and keeps sandbox execution disabled unless configured otherwise.

The demo's C++ synthetic source has an explicit `--synthetic-start-now` option. The first full-stack probes used the legacy fixed capture clock and hit the policy's stale evidence check. The current-time demo uses the same packet generator, detectors and evidence predicates with fresh observation timestamps.

## Coverage and receipts

| Check | Result |
| --- | --- |
| Focused policy and sandbox suites | 64 passed on the final implementation, including ten new sandbox cases. [Test log](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07d/sandbox-final-tests.log) |
| Full FastAPI and PostgreSQL regression | 522 passed with two warnings. This run covered the initial eight sandbox cases. The final focused suite also covered audit rollback and lock timeout. [Test log](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07d/control-plane-tests.log) |
| C++ IDS | 157 passed after rebuild, including synthetic capture, detector, flow and runtime checks. [CTest log](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07d/engine-tests.log) |
| Python agents | 366 passed and six subtests passed. [Test log](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07d/agent-tests.log) |
| React dashboard | 32 Vitest tests passed. TypeScript and Vite build succeeded. [Tests](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07d/frontend-tests.log) · [Build](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07d/frontend-build.log) |
| Disposable full-stack exercise | One deterministic incident, four accepted specialist findings, five isolated ML classifications and one successful sandbox receipt. Pending execution returned 409. After the independent review, fresh policy returned `ALLOW`. Replay and API restart preserved the receipt. The run recorded 85 audits and shut down the test stack. [Receipt](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07d/final-acceptance/results.json) · [Browser log](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07d/final-acceptance/browser.log) · [PostgreSQL shutdown](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07d/postgres-shutdown.log) |
| Historical upgrade | A disposable `0011` approval retained its pending status and gained the decision link under `0012`. The `v1` response builder matched the baseline for empty, PortScan, SynFlood and anomaly evidence. [Migration](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07d/legacy-migration.log) · [Catalogue check](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07d/legacy-catalogue.log) |

The browser and API screens label the action as a sandbox report. A failed handler outcome is terminal for that proposal. A transaction failure before commit leaves no output, so the administrator can submit the same bound request again after recovery. The existing approval queue projects time and policy-generation staleness immediately and performs full current-evidence validation when a review or execution is attempted.

Candidate A's frozen bundle and cutoff were preserved, with the demonstration using generated development inputs. Independent-network validation remains blocked. All supervised classifications remain `RESEARCH_ONLY` advisory evidence, outside operational response and execution.
