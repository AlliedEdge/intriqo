# Intriqo architecture and ML readiness audit

Audit date: 2026-12-14 (Asia/Kolkata). Commit: `c488c2979a9677c6d1159c4d176f756d86878bb8`. Initial tracked working tree: clean.

## Conclusion

Intriqo has a substantial implemented IPv4 IDS and evidence-oriented SOC workflow. Its ML subsystem is an experimental independent Isolation Forest detector, with saved training/evaluation artifacts and a bounded optional worker. Random Forest classification, XGBoost, LSTM and supervised ensemble inference are absent from the inspected implementation. Publication readiness is **NOT READY** for the proposed heterogeneous ML system.

| Layer | Verified status |
|---|---|
| 0 traffic | Live libpcap, classic PCAP replay and synthetic packet sources implemented; TAP/SPAN must be presented as an observable NIC, not separate integrations |
| 1 IDS | Implemented C++20 IPv4 parsing, bidirectional flows, TCP/UDP scans and optional SYN flood; bounded state and optional asynchronous delivery |
| 1b ML | Experimental Isolation Forest v1 baseline and v2 controlled experiment; optional pinned v2 inference worker; no supervised ensemble |
| 2 control plane | Implemented FastAPI, PostgreSQL, JWT/RBAC, event persistence, incident correlation, leased tasks, findings, audit and specialist workflow |
| 3 agents | Implemented four deterministic specialists with optional bounded OpenAI/Ollama reasoning enrichment; demo tools include mocks |
| 4 dashboard | Implemented authenticated React views and workflow controls; ML anomaly receipt and heuristic attack-label display |
| Policy / approval | Implemented fail-closed evaluation and persisted review lifecycle |
| Constrained executor | Absent operational action execution: server `EXECUTION_CAPABILITIES = frozenset()` |

## Critical findings

1. **Research evidence is far too small for native v2 generalisation.** The controlled model fits six benign flows; validation and test each contain nine attack flows and one benign flow. Saved test TP/TN/FP/FN = 9/1/0/0 is a small controlled result, not a validated production FPR or generalisation claim (`models/isolation_forest_v2.py:354–459,892–928`, relative to `ml/src/intriqo_ml/`).
2. **The larger CICIDS2017 baseline has negligible locked-threshold recall.** Saved test TP=20, FN=193736, FP=1992, TN=414723; recall 0.0001032226, F1 0.0002043235. ROC-AUC 0.839073 does not rescue its selected operating point. See report 06 for source artifacts and method.
3. **Real-time ML is retirement-time flow scoring.** Exports occur on idle timeout, capacity eviction or shutdown. Continuous active flows have no maximum-duration export or periodic snapshot. No temporal sequence builder exists (`engine/src/pipeline/pipeline_impl.cpp:45–129`).
4. **Model replacement is not currently configuration-only.** Loader insists on one model hash, threshold, estimator class/parameters and nine-feature order; launcher independently pins hashes (`ml/src/intriqo_ml/inference_v2.py:215–342`, `scripts/intriqo-runtime.sh:24–25`).
5. **Attack classification is heuristic.** `attack_classifier.classify_attack` applies ordered rules after an anomaly; HIGH/MEDIUM/LOW are not calibrated probabilities. UI “Identified attack” can overstate this evidence (`attack_classifier.py:97–252`; `frontend/dashboard/src/features/pages.tsx:694–701`).
6. **Delivery can lose ML decisions.** SQLite reserves before output/HTTP; crashes or failed delivery are not retried on restart. Non-evicting ledger eventually reaches its cap (`ml_worker.py:263–365,556–605`).
7. **Parser coverage affects training validity.** No IPv6, VLAN decapsulation, fragment reassembly or fragment-offset guard in the parser. Fragment payload can be interpreted as a transport header if it passes length checks (`engine/src/packet/parser.cpp:9–30`).

## Evidence and next step

Three local joblib files exist (two byte-identical CIC baseline copies and one v2 model), all outside tracked Git content. V2 model/threshold/contract hashes match loader constants and all 19 entries in its artifact manifest match local bytes. No deserialisation, training or model scoring was performed by this audit. Historical JSON/XML reports are reported as saved evidence, never as current test passes.

Start with a versioned observation/label/partition contract and a defensible PCAP-to-native-feature corpus. Reuse the extractor, validators and provenance tooling. Decide the causal temporal observation unit before implementing LSTM; then develop independent supervised baselines and evaluate them before ensemble integration.

## Scope and limitations

Survey covered tracked repository inventory (795 files), source execution paths, contracts, tests, CI, deployment scripts, documentation and local untracked ML artifacts. It is a static, risk-focused audit, not an exhaustive proof of every line or runtime security. No services, tests, databases, attacks, dependency installs or model jobs were run. External CIC parquet file presence and size were inspected; their full rows were not reread. External raw captures and historical remote claims were not independently reacquired or revalidated. Existing source/configuration files were not modified; only `docs/ml_audit/` reports were added.

## Report navigation

- [00_EXECUTIVE_SUMMARY.md](00_EXECUTIVE_SUMMARY.md)
- [01_SYSTEM_ARCHITECTURE.md](01_SYSTEM_ARCHITECTURE.md)
- [02_CPP_IDS_AND_FEATURE_CONTRACT.md](02_CPP_IDS_AND_FEATURE_CONTRACT.md)
- [03_ML_IMPLEMENTATION_AUDIT.md](03_ML_IMPLEMENTATION_AUDIT.md)
- [04_DATASET_AND_LEAKAGE_AUDIT.md](04_DATASET_AND_LEAKAGE_AUDIT.md)
- [05_ML_INTEGRATION_CONTRACT.md](05_ML_INTEGRATION_CONTRACT.md)
- [06_TESTING_AND_EVALUATION.md](06_TESTING_AND_EVALUATION.md)
- [07_PUBLICATION_READINESS.md](07_PUBLICATION_READINESS.md)
- [08_ML_DEVELOPMENT_REQUIREMENTS.md](08_ML_DEVELOPMENT_REQUIREMENTS.md)
- [09_EVIDENCE_INDEX.md](09_EVIDENCE_INDEX.md)
- [10_CHATGPT_HANDOFF.md](10_CHATGPT_HANDOFF.md)
