# Phase 2C handoff — corpus admission and scalability

Date: 2026-12-16. **Decision C: BLOCKED.** Native development extraction works, but no defensible independent supervised training/validation corpus has been established. The [prospective admission policy](CORPUS_ADMISSION_POLICY.md) and [selection manifest](manifests/phase_02c_admission.json) were frozen before new extraction. Phase 2B's SMB `BLOCKED` result is unchanged. Detailed evidence is in [CORPUS_FEASIBILITY.md](CORPUS_FEASIBILITY.md).

## New development captures

`benign-background-activity.pcapng` (29,711,488 bytes, SHA256 `ad1713f44c4b532d90512136aba3283350a09e7bac717bdd938c54752746282b`) and `attack-bruteforce-ssh.pcapng` (18,518,420 bytes, SHA256 `20497f24d492aa936ce44fcdfdeed1ee2413ab5cbf7f58dbb2144bad9b00c658`) byte-match their verified ZIP members. Conversion preserved all 112,184 and 88,342 packets exactly, including 6 and 93 global timestamp reversals. Complete scans found zero malformed, truncated or fragmented IPv4 packets. The 60-second native replay parsed 108,494 and 86,682 IPv4 packets; unsupported IPv6/non-IP counts were 3,690 and 1,660. No v2 sink drops or receipt mismatches occurred.

Background created **5,686** flows and wrote **5,685** v2 records; SSH created **4,281** and wrote **4,277**. All 9,962 emitted records passed F0/F1 validation. Packet-to-flow audits identified one background and four SSH IAT-invalid flows, each with a within-flow timestamp reversal. The historical SMB capture had nine. Every SMB/SSH loss is TCP traffic to the attacked service, exceeding the frozen **0.1% per-subcategory** exclusion screen despite whole-capture losses below 0.1%. No timestamp was altered or IAT invented.

The existing v1 exporter recovered all 14 v2-missing flow IDs across SMB, SSH and background. All **19,498 common v1/v2 flows** had exact metadata and native-measurement parity. Separate research `F0-no-IAT` and `F1-no-IAT` projections contain 8 and 19 features. An exploratory SMB v1 run dropped 172 records with a 4,096 queue; a separate 65,536-capacity retry wrote all 9,545 with zero drops and supplied parity evidence. V1 lacks live receipt sidecars here, so recovered rows are diagnostic, not a temporal corpus.

Strict `EXACT` positives are **2/9,536 SMB** and **2/4,277 SSH**. `EXACT+QUALIFIED` positives are **7,490/9,536 (78.54%) SMB** and **2,237/4,277 (52.30%) SSH**. Dedicated capture-level qualification yields 3,656 benign admin and 5,685 benign background emitted records, with no `EXACT` packet-level negatives. The attack captures exclude 1,989 and 1,990 recon-nmap TCP flows because GT omits both ports, plus 57 and 50 unmatched UDP observations. The revised adapter requires documented TCP service protocol when SMB/SSH GT omits `Proto`, along with destination port, both endpoints and interval containment. It cannot independently prove every matching service flow malicious. All 14 v1-only rows are qualified under this policy.

## Corpus decision

The [GeNIS methodology](https://pmc.ncbi.nlm.nih.gov/articles/PMC11986601/pdf/) describes one CyberRange, benign activity on February 6–8 and attack steps on February 10–12. Eight scenarios, four HERA flow intervals and shuffled preprocessed files reuse packet parents. Capture/day/generation method therefore tracks class, and independent repeat acquisitions with both classes are undocumented. GeNIS cannot currently supply independent development, validation and test groups.

The [UNSW description](https://research.unsw.edu.au/projects/unsw-nb15-dataset) and local metadata identify two simulation dates and 80 PCAP chunks, which are not 80 independent sessions. Its attack GT schema is detailed, but native-flow benign truth, clock alignment, cross-chunk continuity and independent validation remain unproven. [UNB's re-extraction method](https://www.unb.ca/cic/datasets/cic-unsw-nb15.html) labels remaining unmatched flows benign; this requires its own validation for Intriqo segmentation. No UNSW packet or feature observations were accessed, preserving the external reserve.

The engine has internal realtime PCAP support, but its CLI exposes no paced replay switch. Existing receipts show unpaced computational availability only. Genuine age-bounded LSTM windows remain blocked pending a tested paced or live interface and causal receipt evidence.

## Resources and reproduction

On Intel Core 5 210H (12 logical CPUs), 22 GiB RAM and 266 GiB free dataset storage, source verification, exact conversion/inspection and v2 replay of both new captures took **15.76 s wall**, 102% of one CPU and 62.8 MiB peak RSS. Alignment/Parquet took **2.67 s wall**, 140 MiB peak RSS. Native counters imply 0.79–0.86 million parsed packets/s for these captures. Converted plus v2-derived outputs used 64.45 MB versus 48.23 MB source (1.34×). GeNIS raw packets occupy 3.95 GB; roughly 5.3 GB of comparable outputs is a linear planning estimate, not a full-corpus benchmark. GPU is RTX 4050 6 GB; `nvcc` was unavailable.

The [Phase 2C run](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_02c/phase02c-20261216-a) holds native records, receipts, Parquet and loss audits. [V1 audits](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_02c/v1_audit) hold no-IAT projections and parity reports. From `ml/`, choose a fresh run ID; v2 replay exits 2 while its strict loss gate fails:

```bash
PYTHONPATH=src python -m intriqo_ml.research.pilot_replay --manifest research/manifests/phase_02c_admission.json --run-id phase02c-recheck-001
PYTHONPATH=src python -m intriqo_ml.research.pilot_dataset --manifest research/manifests/phase_02c_admission.json --alignment-config configs/research/genis_alignment_phase02c.json --run-id phase02c-recheck-001
PYTHONPATH=src pytest -q tests/unit/test_phase_02b_pilot.py tests/unit/test_dataset_qualification.py
```

Targeted tests: **14 passed, 0 failed, 0 skipped** after correcting one new fixture expectation. Full reproduction of v1 uses the same engine command recorded in the [v1 audit module](../src/intriqo_ml/research/native_v1_audit.py) with `--feature-schema flow_features.v1`, 60-second timeout and 65,536 queue capacity, followed by that module's CLI. Before Phase 3, resolve independent parent groups, negative and qualified-positive truth, category-specific IAT loss and temporal availability. No model training or production change occurred.

For example, reproduce the SSH v1 parity audit after a v2 recheck (substitute its new run ID below):

```bash
../build/intriqo-runtime-release/engine/intriqo-engine --pcap /run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_02c/genis-v1-attack-bruteforce-ssh/capture.pcap --feature-schema flow_features.v1 --feature-output /run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_02c/phase02c-recheck-001/ssh-v1.jsonl --feature-queue-capacity 65536 --sink file --output /run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_02c/phase02c-recheck-001/ssh-v1-events.jsonl --flow-idle-timeout 60 --max-active-flows 100000 --log-level error
PYTHONPATH=src python -m intriqo_ml.research.native_v1_audit --v1 /run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_02c/phase02c-recheck-001/ssh-v1.jsonl --v2 /run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_02c/phase02c-recheck-001/genis-v1-attack-bruteforce-ssh/native_features_v2.jsonl --capture-id genis-v1-attack-bruteforce-ssh --inspection /run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_02c/genis-v1-attack-bruteforce-ssh/full_capture_inspection.json --annotations /run/media/rayan/Workspace/08_Datasets/GeNIS/0-info/genis-ground-truth.csv --config configs/research/genis_alignment_phase02c.json --output /run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_02c/phase02c-recheck-001/ssh-v1-audit.json --features /run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_02c/phase02c-recheck-001/ssh-no-iat.parquet
```
