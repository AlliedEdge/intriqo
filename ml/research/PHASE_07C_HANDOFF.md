# Phase 7C handoff

Intriqo is ready to demonstrate deterministic packet processing and investigation, supervised research classifications and the existing policy review boundary on a disposable installation. The Phase 7C exercise compiled the IDS, started the PostgreSQL-backed services, replayed two synthetic inputs, captured the dashboard in Chrome and shut down its processes and database. The architecture audit records the remaining implementation and verification gaps.

- [Original-architecture acceptance](FINAL_ARCHITECTURE_AUDIT.md)
- [Reproducible FYP walkthrough](FYP_DEMONSTRATION_GUIDE.md)
- [Deployment, health and shutdown](DEPLOYMENT_AND_OPERATIONS.md)
- [Reliability and functional limits](KNOWN_LIMITATIONS.md)

## Fresh-engine acceptance results

| Check | Observed result |
| --- | --- |
| Deterministic input | 20 packets parsed, ten flows, one `PORT_SCAN` accepted via HTTP and one incident |
| Development PCAP | 13 packets parsed, five native v2 features written, zero feature drops |
| Frozen ensemble | Five valid singleton results, four at or above threshold and one below, all cold starts |
| REST and PostgreSQL | Five advisory deliveries, five retrieved rows, no incident or task linkage |
| Dashboard | Chrome verified five classification rows, advisory detail and the persisted policy denial on the response finding |
| Specialist workflow | Four processes and four accepted findings, zero manual specialist task creations, overall `PARTIAL` |
| Policy and review | Self-review HTTP 403, independent approval recorded, validation still `DENY`, `execution_permitted=false` |
| Recovery and shutdown | Threat-intel worker replaced, API restarted, history retained, 76 audit records, harness-owned processes and database resources removed |
| CUDA unavailable | Separate local run recorded five abstentions with null scores, no scored rows and exit code 1 |

The fresh-engine harness reported **14.17 seconds** from deterministic packet replay through specialist workflow completion. For the five subsequent advisory observations, the worker's median measured inference time was **82.59 ms**, with **113.79 ms** maximum. Median queue wait was **186.67 ms**. Summed REST delivery time for the five receipts was **396.99 ms**. These measurements describe this short synthetic run on the selected CUDA host. The API and dashboard listeners closed and the temporary PostgreSQL port stopped accepting connections at shutdown.

[Acceptance receipt](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07c/demonstration/results.json) · [Deterministic engine trace](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07c/demonstration/engine.log) · [Native feature trace](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07c/demonstration/feature-engine.log) · [ML stats](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07c/demonstration/shadow-stats.json) · [Shutdown transcript](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07c/postgres-shutdown.log)

## Regression coverage

| Suite | Result and scope |
| --- | --- |
| C++ engine | **157 passed** after rebuilding with PCAP support. Capture adapters, packet parsing, flow handling, native export, detector behavior and sink bounds. [CTest log](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07c/fresh-engine-tests.log) |
| FastAPI and PostgreSQL | **514 passed**, two warnings, using a freshly migrated disposable regression database. Authentication, role and actor checks, event validation and replay, investigations, leases, policy, approval and packet lifecycle. The acceptance run separately used the rebuilt engine. [Control-plane log](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07c/control-plane-tests.log) |
| Python agents | **366 passed**, six subtests passed. Specialist execution, evidence validation, leases, retry, bounded provider handling and proposal constraints. [Agent log](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07c/agent-tests.log) |
| Frontend | Type checking and production bundle succeeded. **32 Vitest tests passed**, plus live Chrome classification and finding checks in the acceptance run. [Build](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07c/frontend-build.log) · [Tests](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07c/frontend-tests.log) · [Browser](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07c/demonstration/browser.log) |
| ML | **757 passed**, five skipped, 14 warnings in the unit and selected native integration suites from `ml/`. Coverage included malformed inputs, receipt order, history reset, bounded queues, shutdown and the diagnostic I/O regression. One CUDA-native test passed separately with local artifact paths set. It checked native v1/v2 feature equality, soft vote, threshold decisions and digest rejection using a tampered temporary copy. [Suite](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07c/ml-repo-root-tests.log) · [CUDA test](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07c/cuda-regression.log) |

The broader ML suite expects the `ml/` working directory for research-relative fixtures. A repository-root invocation failed on a missing relative fixture path. The rerun from `ml/` passed. The five skips on that run included the CUDA test rerun separately and tests requiring additional local fixtures or explicit configuration. Controls from Phase 7B supply measured queue stress, backend crash recovery and delivery during service outages, as identified in [Known limitations](KNOWN_LIMITATIONS.md).

## Changes and remaining acceptance gaps

- Reused the disposable workflow harness, adding optional native feature replay, CUDA scoring, REST readback and browser evidence. The scoped two-administrator review uses a policy created only in the disposable database.
- Separated optional diagnostic write failure from REST delivery in an active worker. Added a counter for local ledger suppression distinct from server-confirmed duplicates.
- Live physical ingress and external reasoning providers still need a separate exercise. The dashboard has finding-scoped review and lacks a global approval queue. The proposed constrained executor has no implementation.
- The Candidate A manifest digest remains `2e94c138ba9ef337431a5d984e0d9b900013c28050d4cd664914303bc4083e1a`, with inclusive cutoff `0.38190826773643494`. Phase 7C preserved frozen artifacts and evaluation receipts and used generated development inputs for inference. Independent-network validation remains blocked. The supervised ensemble remains `RESEARCH_ONLY`.
