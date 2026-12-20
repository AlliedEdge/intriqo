# Phase 4A UNSW-NB15 native pilot report

**Scope:** January 22, 2015, chunk 1 for native labels and a bounded chunk 1→2 continuity check. February was not extracted or scored. The [prospective pilot manifest](manifests/phase_04a_unsw_pilot.json) selected chunk 1 before its flow observations were read. Phase 2A had already inspected 10,000 packets from the first chunk on each date. A separate [access deviation](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_04a/february_access_deviation_v1.json) records four February first-row reads during Phase 4A CSV and GT probing. This violated the no-February-observation instruction; February remains unscored but is not wholly unobserved.

## Source, chronology and continuity

The [source verification receipt](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_04a/january_source_verification_v1.json) compares both chunks, original CSV 1 and attack GT with the recovery manifest, which records only sizes and no published or remote checksum. Locally, `1.pcap` is **1,000,000,847 bytes**, SHA-256 `5f5c1b558d42e818f169b4035c7cf185a7c15da7718127927b316dd1189e2b61`; adjacent `2.pcap` is **1,000,000,159 bytes**, SHA-256 `fe21a8b34f38701cbf82dbebccc5cae628ccb1f035cf8a2c9da398a5d96dd1ca`. Sizes match the pre-existing recovery manifest; local hashes provide change detection, not independent publisher authenticity.

The complete [chunk 1 scan](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_04a/january_chunk1_inspection.json) found **1,800,680** packets, Linux cooked v1 datalink 113, microsecond timestamps, **3 global timestamp reversals**, **4 IPv4 fragments**, zero sampled truncation or malformed IPv4 header, 254 non-IP packets. Native v2 replay saw 1,800,680 packets, parsed 1,800,421, classified **5 malformed** and 254 unsupported, created and wrote **22,997** flows with zero feature drops, overflows or validation failures. Receipt hashes and ordinals matched all 22,997 records; 17,450 were observed while the engine was running. Four fragments explain at most four of the five deep-parser rejections; the residual rejection is unresolved. No packet timestamps or order were altered.

The [boundary probe](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_04a/january_boundary_probe_v1.json) found chunk 2 begins **9 µs** after chunk 1 ends, eight shared bidirectional five-tuples in the last/first 1,000 packets and zero identical packet-payload hashes in that bounded comparison. The [lossless combined PCAP](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_04a/january_chunks1_2_combined.pcap.receipt.json) preserves the first global header followed by both complete packet-record streams; its 2,000,000,982 bytes and SHA-256 `ff84152b7f09d47a7c0f52696f07106c716a43f05eb052e6d40adb9c88c9600c` were read back after atomic creation. The [complete combined scan](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_04a/january_chunks1_2_combined.inspection.json) found 3,415,660 packets, 18 fragments and 6 global reversals. Combined v2 replay wrote all **39,758** flows without feature loss or receipt mismatch. The [continuity audit](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_04a/january_continuity_audit_v1.json) found **13 actual native flows spanning the chunk boundary**. Resetting the engine at each file would censor these flows, so all single-chunk shutdown flushes and first/last 60-second rows are excluded from supervised pilot use. The boundary packet duplicate test is a bounded probe, not proof of complete duplicate-free ancestry.

## Native features and label transfer

Independent v1 and v2 chunk-1 replays each wrote **22,997** records. All flow IDs were common, and all common metadata (apart from run UUID) and native measurement fields matched exactly; [parity receipt](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_04a/jan1_v1_v2_parity_v1.json). There were **zero v2 IAT-invalid/missing flows** in this pilot, including zero in observed attack families. F0 (9) and F1 (20) are valid on all exported v2 records. Separate v1-derived F0-no-IAT (8) and F1-no-IAT (19) projections preserve their own order and values; none fills a missing v2 IAT field. The v1 run has engine counters and parity evidence but no live per-record receipt ledger. No-IAT integration into a versioned production worker remains future work.

The [label contract](UNSW_NATIVE_LABEL_CONTRACT.md) defines five-tuple/time alignment, a prospective one-second source precision allowance, whole-flow source and positive-GT coverage, and explicit unknown/conflict statuses. The authoritative [pilot tables](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_04a/jan1-pilot-v2/pilot_dataset_report.json) contain separate typed Parquet for each of four native feature sets, labels, provenance, alignment evidence and exclusions, keyed by immutable observation ID. The first dataset build `jan1-pilot-v1` is superseded by `v2` after strengthening whole-flow GT coverage; both happened to produce the same counts. The final builder verified every raw record hash against the receipt and every v1/v2 common record.

| Alignment before capture exclusions | Native flows |
|---|---:|
| EXACT | 22,663 |
| QUALIFIED_POSITIVE / QUALIFIED_BENIGN | 4 / 2 |
| AMBIGUOUS / PARTIAL / UNKNOWN | 318 / 1 / 9 |

The exclusion ledger records **2,122** boundary-window rows, **1,695** shutdown-flush rows and **6** fragment-pair/time quarantines; counts overlap, so they must not be summed. After all exclusions, **20,570** flows remain eligible: **19,212 explicit-source benign** and **1,358 source-positive/GT-corroborated attacks**. The attack-family counts are Fuzzers 635, Exploits 381, Reconnaissance 190, DoS 63, Generic 56, Shellcode 26, Worms 4, Backdoors 3. Original CSV 1 had 23,706 pilot-overlapping source rows; 14 nondecimal pseudoports were rejected. The original CSV is not time-sorted, so the entire January CSV 1 was scanned. The per-status sample audit and provenance keys are in the dataset report. Neither unmatched traffic nor GT absence was labelled benign.

## Chronological development smoke

The fixed [split receipt and model smoke](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_04a/jan1-rf-smoke-v2/smoke_result.json) used a boundary **600 seconds after pilot start**, with **60 seconds purged on each side**, and removed any shared five-tuple or source-annotation group across blocks. There were zero such cross-block groups. This cut was specified after initial label coverage inspection but before model fitting or scoring. Training: 10,783 benign / 764 attack; within-January validation: 5,403 benign / 297 attack. A fixed RF40, depth 10, F1-no-IAT fit at threshold 0.5 took **0.154 s**; 5,700-row prediction took **0.027 s**. The within-acquisition smoke yielded TP 286, FN 11, FP 262, TN 5,141; recall **96.30%**, FPR **4.85%**, precision **52.19%**, tie-aware AP **0.4233**. No hyperparameter or threshold search was conducted. This only verifies native feature-to-model compatibility and a limited January development split. It is not an independent validation or deployable operating point.

## Measured resources and scaling

| Operation | Scope | Wall time | Peak RSS | Notes |
|---|---:|---:|---:|---|
| Full packet inspection plus local SHA-256 | 1.00 GB, 1.801M packets | 21.95 s | 42 MiB | Two reads; packet scanner itself dominates. |
| V2 replay and receipt verification | 1.00 GB | 5.72 s | 47 MiB | 315k source packets/s end to end; engine runtime 3.27 s. |
| V1 replay | 1.00 GB | 2.83 s | 29 MiB child | Same 22,997 flow IDs. |
| Annotation indexing and typed dataset build | 22,997 flows | 13.35 s | 319 MiB | Annotation prefix 2.7–2.9 s; core join/build ~6 s; hashing/serialization included. |
| Combined full inspection | 2.00 GB, 3.416M packets | 36.82 s | 34 MiB | 18 fragments. |
| Combined v2 replay/receipts | 2.00 GB | 10.04 s | 51 MiB | 340k source packets/s end to end. |

The one-chunk v1, v2 and final Parquet outputs occupy **69.36 MB** versus **1.00 GB** source (0.069× output/source); the temporary two-chunk combined PCAP adds **2.00 GB**, and its v2 continuity outputs add **76.54 MB**. January has 53 chunks totalling **53.86 GB**. A simple observed-rate projection gives roughly 5–6 minutes v2 replay, 17–20 minutes complete packet inspection and ~3.7 GB similar derived tables; **these are planning estimates**, not a measured full-date benchmark. Attack mix, packet size, flow density, annotation collisions and sink load may change rates or memory substantially. A full combined file would also require about 54 GB scratch, so sequential parent-stream processing with a validated bounded streaming adapter and checkpointed source hashes/receipt ranges is the next scalability design. Do not run 53 independent flow-state resets or launch full January extraction automatically.

## Readiness and reproduction

Binary development is **limited exploratory readiness** on these source-qualified January blocks; corpus admission remains **BLOCKED**. Chronological validation is only within the same acquisition. Family classification is blocked by rare-class support and one parent. February date-level testing is reserved and blocked pending ancestry/clock/label gates; the February CSV peek must be disclosed. Genuine temporal LSTM is blocked: unpaced replay receipt time is compute time. The smallest future research-only change is to expose `PcapReplayConfig.realtime` from `engine/tools/engine_main.cpp` (currently hard-coded `false`) through a separate research executable or strictly scoped flag, with tests for packet order, sleep timing, shutdown, loss and receipt causality. A paced interface plus independent sessions is required before age-bounded windows.

From `ml/`, set `PYTHONPATH=src` and use fresh output paths. The reusable research entry points for the repeatable parts are:

```bash
export PYTHONPATH=src
PY=/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03a/env/bin/python
ROOT=/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_04a
UNSW=/run/media/rayan/Workspace/08_Datasets/UNSW-NB15
$PY -m intriqo_ml.research.unsw_pcap_concat --first "$UNSW/pcap files/pcaps 22-1-2015/1.pcap" --second "$UNSW/pcap files/pcaps 22-1-2015/2.pcap" --output "$ROOT/recheck-chunks1-2.pcap"
mkdir -p "$ROOT/recheck-jan1-v1"
../build/intriqo-runtime-release/engine/intriqo-engine --pcap "$UNSW/pcap files/pcaps 22-1-2015/1.pcap" --feature-schema flow_features.v1 --feature-output "$ROOT/recheck-jan1-v1/native_features_v1.jsonl" --feature-queue-capacity 65536 --sink file --output "$ROOT/recheck-jan1-v1/events.jsonl" --flow-idle-timeout 60 --max-active-flows 100000 --log-level error
$PY -m intriqo_ml.research.unsw_pilot_dataset --source-csv "$UNSW/CSV Files/UNSW-NB15_1.csv" --gt-csv "$UNSW/CSV Files/NUSW-NB15_GT.csv" --v1-path "$ROOT/jan1-v1-diagnostic-v1/native_features_v1.jsonl" --v2-path "$ROOT/jan1-v2-diagnostic-v1/native_features_v2.jsonl" --receipts-path "$ROOT/jan1-v2-diagnostic-v1/observation_receipts.jsonl" --replay-report-path "$ROOT/jan1-v2-diagnostic-v1/replay_report.json" --inspection-path "$ROOT/january_chunk1_inspection.json" --boundary-path "$ROOT/january_boundary_probe_v1.json" --output "$ROOT/recheck-pilot"
$PY -m intriqo_ml.research.unsw_training_smoke --dataset "$ROOT/recheck-pilot" --output "$ROOT/recheck-rf-smoke"
$PY -m pytest -q tests/unit/test_unsw_phase04a.py tests/unit/test_phase_02b_pilot.py tests/unit/test_dataset_qualification.py
```

The [handoff](PHASE_04A_HANDOFF.md) includes the native replay invocation and remaining gates. No production pipeline or worker was changed.
