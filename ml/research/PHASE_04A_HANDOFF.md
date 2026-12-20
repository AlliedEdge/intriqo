# Phase 4A handoff — UNSW native pilot

**Decision:** a January-only native binary development smoke is feasible, but native corpus admission remains **BLOCKED**. No February PCAP was extracted or model-scored, no full-date extraction was launched, and no production interface, worker, driver, original dataset, commit or push was changed. The first 10,000 packets of each date's first chunk had been structurally inspected in Phase 2A. During Phase 4A, a format probe displayed one February row from each of CSV 3 and 4; bounded CSV 2 and attack-GT scans each read a first February row before stopping. This violates the requested no-February-observation boundary. The [deviation receipt](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_04a/february_access_deviation_v1.json) records it; February is unscored but not wholly unobserved.

## Evidence

The [pre-access pilot manifest](manifests/phase_04a_unsw_pilot.json) chose January chunk 1 and provisional January/February date parents. Chunk 1 is 1,000,000,847 bytes, local SHA-256 `5f5c1b558d42e818f169b4035c7cf185a7c15da7718127927b316dd1189e2b61`. Its complete scan found 1,800,680 packets, 4 IPv4 fragments and 3 global timestamp reversals. V2 parsed 1,800,421 packets, classified 5 malformed and 254 unsupported, and wrote all 22,997 created flows with zero feature drops or receipt mismatches. One deep-parser rejection remains unexplained beyond the four known fragments. Independent v1 replay wrote the same 22,997 flow IDs; all common metadata and native measurements matched. Full-IAT F0/F1 and separate no-IAT F0/F1 projections were valid on every exported flow, with **zero IAT-invalid losses** in this pilot.

Chunk 2 starts 9 µs after chunk 1 ends. A [lossless two-chunk combination](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_04a/january_chunks1_2_combined.pcap.receipt.json) and replay found **13 flows that span the file boundary**, confirming that independent file resets would change flow observations. The combined 3,415,660-packet replay wrote 39,758 flows with zero feature/receipt loss. The single-chunk supervised pilot excludes boundary-window and shutdown-flush rows. The [pilot report](UNSW_NATIVE_PILOT_REPORT.md) records packet, continuity, resource and disk measurements.

The [label contract](UNSW_NATIVE_LABEL_CONTRACT.md) uses explicit original CSV labels, a frozen one-second source timestamp allowance, unique bidirectional tuple and whole-native-interval matching, plus positive attack-GT corroboration and benign GT conflict checks. It never labels unmatched rows benign. From 22,997 native flows, alignment yielded 22,663 EXACT, 4 qualified positive, 2 qualified benign, 318 ambiguous, 1 partial and 9 unknown. After overlapping boundary, shutdown and fragment-pair exclusions, the [authoritative typed pilot](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_04a/jan1-pilot-v2/pilot_dataset_report.json) contains **19,212 eligible benign and 1,358 eligible attack** flows. Eight families occur, but Worms has 4 and Backdoors 3 eligible rows. Original CSV labels and attack GT may share generation ancestry; benign truth is source-explicit and conflict-screened, not independently verified at packet level.

The January chronological [RF40 F1-no-IAT smoke](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_04a/jan1-rf-smoke-v2/smoke_result.json) used a time cut 600 seconds after pilot start, a 60-second purge on each side and no shared tuple or source-annotation groups. The cut was specified after initial label coverage review but before fitting. Training had 10,783 benign / 764 attack and within-acquisition validation 5,403 / 297. At fixed 0.5, validation TP 286, FN 11, FP 262, TN 5,141: **96.30% recall, 4.85% FPR, 52.19% precision, tie-aware AP 0.4233**. Fit took 0.154 s. This is a feature-to-model compatibility check, not independent validation or a deployment point.

## Readiness decisions

| Gate | Decision |
|---|---|
| A. Native binary development training | **Limited exploratory only** on January source-qualified, censored rows; corpus admission still BLOCKED. |
| B. Chronological validation | **Limited within-acquisition diagnostic** with purge and grouping; one simulation date cannot establish network generalisation. |
| C. Family classification | **BLOCKED** by rare families, one parent and unresolved annotation ancestry. |
| D. Independent date-level testing | **BLOCKED/reserved** pending parent ancestry, source/clock/label gates; disclose February row access. |
| E. Genuine temporal LSTM | **BLOCKED** until tested paced/live receipt semantics and independent sessions; unpaced replay time is compute time. |

## Resources and next actions

Chunk-1 inspection plus hash took 21.95 s and 42 MiB peak RSS. V2 replay plus receipts took 5.72 s and 47 MiB; typed annotation/Parquet build took 13.35 s and 319 MiB. One-chunk v1/v2/Parquet outputs used 69.36 MB versus 1.00 GB source. January has 53 chunks, 53.86 GB; observed-rate linear projections are only planning estimates. Do not scale automatically. Design a resumable single-parent stream with source/receipt checkpoints and bounded storage, then resolve the unexplained parser rejection and assess label provenance across more January blocks. The smallest future research-only temporal change is exposing internal `PcapReplayConfig.realtime` through a scoped executable/flag with packet-order, timing, loss and receipt-causality tests. Do not use an unpaced export to make age-bounded LSTM windows.

Generated data and [checksums](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_04a/artifact_index_v1.json) are outside Git. The [pilot report](UNSW_NATIVE_PILOT_REPORT.md) gives replay and dataset reproduction commands. From `ml/`, the core API invocation used for the bounded v2 replay was:

```bash
PYTHONPATH=src /run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03a/env/bin/python - <<'PY'
from pathlib import Path
from intriqo_ml.research.pilot_replay import replay_capture
root = Path('/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_04a')
replay_capture(capture={'capture_id':'unsw-20150122-chunk01','capture_session_id':'unsw-20150122','parent_group':'unsw-20150122'}, pcap=Path('/run/media/rayan/Workspace/08_Datasets/UNSW-NB15/pcap files/pcaps 22-1-2015/1.pcap'), engine=Path('../build/intriqo-runtime-release/engine/intriqo-engine'), output_dir=root/'recheck-jan1-v2', run_id='recheck-jan1-v2', timeout=900, feature_queue_capacity=65536, max_receipt_identities=1000000)
PY
PYTHONPATH=src /run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03a/env/bin/python -m pytest -q tests/unit/test_unsw_phase04a.py tests/unit/test_phase_02b_pilot.py tests/unit/test_dataset_qualification.py
```

**Targeted tests: 18 passed.** All fitted artifacts remain research-only. Stop after Phase 4A.
