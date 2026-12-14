# Phase 1 handoff — research foundation and observation contract

Date: 2026-12-14. Phase 1 documentation complete; scientific implementation/training remains gated. Repository baseline reported by the audit: `c488c2979a9677c6d1159c4d176f756d86878bb8`. No source, production contract, model artifact or architecture was changed; no dependencies installed, data downloaded, traffic generated, models trained or commits made.

## Verified findings

The existing isolated Layer 1b worker consumes retired native `flow_features.v2` records with nine ordered inputs. RF, XGBoost, genuine temporal LSTM and heterogeneous supervised ensemble are absent according to the existing ML audit; no broad repository re-audit was performed. Current IF v1/v2 models are experimental. The controlled v2 experiment fitted only six benign flows, with one benign and nine attack observations per evaluation split, per audited receipts; those are not new results.

Targeted source checks confirm that feature export is retirement-only. `metadata.timestamp` is packet `last_seen`, not observation availability. Neither the wire record nor the worker's `(record,line_number)` queue stores per-record receipt time; inference and reservation timestamps occur later. The current replay helper reads output only after engine completion. No actual per-observation availability timestamp is recorded in these paths.

The external CICIDS2017 directory contains eight derived Parquet files and no raw PCAP found in that tree. Root datasets/pcaps and ML raw/processed directories are placeholders. Controlled native exports/manifests exist, but **all 12 recorded raw PCAP source paths are currently absent**. This is a location-specific finding, not proof that no other copy exists. CSE-CIC-IDS2018 has an unresolved metadata investigation; IoT-23 has a historically rejected truncated scenario and unqualified derived-label alignment. No candidate is presently a publication-grade supervised/temporal corpus.

## Decisions and justification

Primary task: binary BENIGN/ATTACK classification of the current retired flow segment. This avoids prematurely assuming common family taxonomies, but still requires independently justified positive and negative truth. Secondary tasks are corpus-qualified multiclass classification, independent benign-trained IF anomaly detection, and gated temporal classification of that same target. UNKNOWN/PARTIAL/AMBIGUOUS truth never becomes benign; heuristic attack names never become labels.

Choose approach A, retired-flow classification plus causal retired-flow history, initially. It can support research without C++ changes through a future research-side availability collector. Approach B, periodic active-flow observations, requires a new engine contract and is deferred. Retirement is not TCP close and may be delayed indefinitely for active flows; no early-warning or bounded detection-delay claim is warranted.

Proposed sidecar observation contract: `intriqo.research.retired_observation.v1`. Identity binds collection run, stream epoch, engine UUID and flow ID, with record hash/stream position. Capture/parent/session and packet first/last times remain provenance. A future collector stamps UTC/monotonic receipt and increasing ordinal before inference queueing; this measures collector availability, not exact engine retirement.

Group temporal history by sensor/session/epoch and unordered IPv4 endpoint pair, with addresses used only as state keys. Order by causal receipt ordinal, never last_seen. Candidate lengths 1/4/8/16/32 include the target; stride 1; proposed maximum 32 observations and 300 seconds. Use explicit masks, cold-start prediction, bounded group state, deterministic tie rules and session/epoch/split resets. Late records append on actual receipt; earlier predictions remain unchanged. Mixed-label histories predict only the current segment label. Split sessions before window construction. Unpaced replay seconds cannot stand for historical network time.

RF/XGB predict the same target as LSTM. Compare current-only trees with LSTM length 1 and full history, and include equal-history tree summaries to distinguish history contribution from architecture. IF produces a separate anomaly score. No arbitrary CSV reshaping is permissible.

Proposed research projections preserve production v2:

- F0 (`intriqo.research.native.F0.v1`): duration_seconds, packet_count, packets_per_second, minor_direction_packet_fraction, mean_ipv4_packet_bytes, ipv4_direction_byte_imbalance, syn_packet_fraction, fin_packet_fraction, flow_iat_std_seconds.
- F1 (`intriqo.research.native.F1.v1`): F0 plus byte_count, bytes_per_second, sorted directional mean IPv4 byte sizes (min/max), RST/initial-SYN/SYN-ACK/ACK-only packet fractions and three existing handshake booleans: 20 inputs total. All derive exclusively from verified existing measurements; no expected superiority is asserted.

All inputs are available externally at retirement receipt. Validate finite values, counters, ratios and timing; reject missing/invalid records rather than invent values. Raw IPs, ports, dataset/capture IDs, schedule/time shortcuts and labels are excluded. Full definitions, units, ranges, dtypes, missing policy and sources are in FEATURE_CONTRACT.

## Corpus recommendation

Use controlled saved native exports only for engineering fixtures; locate and hash-check originals before claiming replay reproducibility. Conditional primary scientific corpus: bounded CSE-CIC-IDS2018 raw packets with independently alignable annotations, only after clock/NAT/protocol/log/benign-truth issues are resolved. Conditional independent external corpus: UNSW-NB15 raw packets with authoritative label alignment, native projection and session qualification. Neither is locally ready. Do not combine datasets just to add rows or treat corrected/original CIC captures as independent corpora. Current CIC Parquet supports only the legacy three-feature study and lacks verified chronology.

## Hypotheses and evaluation

Test whether RF/XGB improve over simple baselines; causal history adds information beyond current-only/equal-history comparators; heterogeneous fusion improves over its strongest member; calibration improves probability quality; native projections transfer across environments; independent IF detects withheld attack families; and qualifying models meet deployment resource budgets. Adaptive weighting is optional exploratory work, not presumed novelty. Each hypothesis has a comparator, variables, experiment, success rule and confounders in RESEARCH_CHARTER; no references/results are invented.

Use capture/parent/session-aware chronological partitions, label-blind contamination checks, training-only transforms, equal model tuning budgets and forward group-time validation. Stacking requires genuine out-of-fold or disjoint meta-training predictions; calibration and threshold roles must be independent of their evaluation rows. Lock all selections/thresholds before sealed internal/external tests. Keep withheld families absent from development. Report class support/missing classes rather than manufacture coverage.

Primary supervised metric is macro F1 alongside benign FPR; also report per-class recall, balanced accuracy, MCC, AP, log loss/Brier/ECE/reliability and computational costs. Document seeds, paired session-aware confidence intervals, ablations, exclusion coverage and negative results. Historical visible test sets cannot be called newly unseen. No arbitrary accuracy target establishes publishability.

## Critical blockers and unresolved decisions

1. No qualified native-compatible independently labelled scientific corpus; controlled raw paths missing; public negative truth/clock/label joins unresolved.
2. No availability receipts, causal sequence builder or demonstrated repeated-session temporal support. LSTM and the full three-member supervised ensemble must wait for the temporal acceptance gate.
3. Existing controlled benign-only training split cannot train supervised attack classifiers. New corpus-qualified grouped chronological class support is required.
4. Deployment FPR/error costs, detection-delay tolerance, CPU/RAM/load budgets, final context limits and calibration/meta-training group capacity remain undecided. These require deployment requirements and development evidence, not test tuning.
5. Cross-corpus multiclass taxonomy, literature positioning and authoritative data use/version evidence need later verification. No novelty/generalisation claim is established.
6. Production loader is pinned to the existing IF package. New models need separately versioned future worker/package adaptation; the architecture remains isolated and unchanged.

## Exact source paths and Phase 2 prerequisites

All paths are relative to the Intriqo root:

| Claim / next gate | Evidence |
|---|---|
| Nine inputs, lifecycle and measurement semantics | `docs/ml_audit/02_CPP_IDS_AND_FEATURE_CONTRACT.md`; `engine/src/features/flow_feature_record.cpp`; `engine/src/features/flow_feature_record_v2.cpp`; `engine/src/pipeline/pipeline_impl.cpp`; `ml/src/intriqo_ml/flow_features_v2.py` |
| Missing receipt timestamps | `engine/src/features/flow_feature_record.cpp::from_flow/to_json`; `ml/src/intriqo_ml/ml_worker.py::MLWorker.run`; `ml/src/intriqo_ml/native_v2_eval/replay.py::replay_native_v2` |
| Model absence / six benign fitting rows / pinned loader | `docs/ml_audit/03_ML_IMPLEMENTATION_AUDIT.md`; `ml/src/intriqo_ml/models/isolation_forest_v2.py`; `ml/src/intriqo_ml/inference_v2.py` |
| Local captures / qualified-data blockers | `ml/artifacts/feature-analysis/controlled-v2/completed_capture_manifest.json`; `ml/artifacts/feature-analysis/v2/cicids2017_reconstruction_status.json`; `ml/artifacts/feature-analysis/cse-cic-ids2018/dataset_verification.json`; `ml/artifacts/feature-analysis/iot23/dataset_verification.json` |
| Preparation / alignment / split limitations | `ml/configs/datasets/cicids2017-dev.json`; `ml/src/intriqo_ml/datasets/prepare.py`; `ml/src/intriqo_ml/native_v2_eval/alignment.py`; `ml/src/intriqo_ml/native_v2_eval/splits.py` |
| Architecture / scientific gates | `docs/ml_audit/10_CHATGPT_HANDOFF.md`, `04_DATASET_AND_LEAKAGE_AUDIT.md`, `05_ML_INTEGRATION_CONTRACT.md`, `07_PUBLICATION_READINESS.md` |

Before Phase 2: qualify corpus and immutable labels/hashes; freeze supported targets and feasible grouped chronological partitions; decide operating/resource budgets; establish receipt collection and online/offline temporal parity before LSTM; lock an environment and experiment manifest; then implement the minimal research-only package proposed in EXPERIMENTAL_PROTOCOL. Preserve IF artifacts and production inference isolation. No proposed module structure is implemented in Phase 1.

Supporting documents: [RESEARCH_CHARTER.md](RESEARCH_CHARTER.md), [OBSERVATION_CONTRACT.md](OBSERVATION_CONTRACT.md), [FEATURE_CONTRACT.md](FEATURE_CONTRACT.md), [DATASET_FEASIBILITY.md](DATASET_FEASIBILITY.md), [EXPERIMENTAL_PROTOCOL.md](EXPERIMENTAL_PROTOCOL.md). Stop here before implementation.
