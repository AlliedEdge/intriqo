# Phase 2A handoff — dataset qualification and research infrastructure

Date: 2026-12-15. Phase 2A stops before Phase 2B, model training, production changes and bulk conversion. The detailed evidence and limitations are in [DATASET_QUALIFICATION.md](DATASET_QUALIFICATION.md); the complete per-file receipts are in `research/manifests/`.

## Implemented and checked

The typed research-only CLI at `src/intriqo_ml/research/dataset_qualification.py` reads `configs/research/datasets.json`. It inventories five dataset trees, distinguishes archive from extracted-file evidence, checks the UNSW recovery source manifest, streams source MD5s and optional extracted-member byte comparisons, writes deterministic JSON atomically, reuses unchanged receipts, and scans PCAP/PCAPNG records with bounded memory. `--dataset` and `--archive` permit scoped reruns; `--full` scans configured captures to EOF. Structured log lines report progress and failures are explicit. Seven synthetic unit tests passed (`pytest -q tests/unit/test_dataset_qualification.py`: **7 passed in 0.03 s**). No unrelated suite ran.

| Dataset | Actual files / bytes in directory | Verification and remaining errors |
|---|---:|---|
| UNSW-NB15 | 825 / 109,167,168,846 | 818 source files currently match source-manifest sizes; 7 recovery support files unverified. Recovery report says 818/818 size verified, 0 checksum verified, 0 missing/incomplete/corrupt now; current check finds no missing/mismatched paths or listed directories. |
| GeNIS | 97 / 13,318,316,933 | Five original ZIPs match [Zenodo v1.0.0 MD5s](https://zenodo.org/records/14919237); all 97 extracted members match ZIP names/sizes. Two `0-info` CSVs also match verified archive bytes. Other extracted bytes have not been compared. |
| CSECICIDS2018_improved | 10 / 36,044,466,483 | All ten CSV names/sizes match the local ZIP; source checksum unknown. |
| CICIDS2017_improved | 5 / 1,152,270,765 | All five CSV names/sizes match the local ZIP; source checksum unknown. |
| cicids2017 | 50 / 430,441,770 | Legacy derived files present; no trusted source verification. |

Main integrity statuses: 818 `SOURCE_SIZE_VERIFIED`, 112 `STRUCTURE_VERIFIED`, 57 `UNVERIFIED`, zero currently `MISSING` or `CORRUPTED`. The five GeNIS **archives** are separately `SOURCE_CHECKSUM_VERIFIED`; that status does not automatically pass to extracted bytes. The recovery report says one previously corrupt UNSW transfer was recovered; no current size mismatch remains. Inventory flags an empty recovery lock and eight empty Hugging Face cache locks; these are support artifacts, not missing dataset files. The [improved CIC release index](https://intrusion-detection.distrinet-research.be/CNS2022/Datasets/) supports ZIP names and approximate sizes, but provides no exact authenticated member digest inventory.

## Scientific findings and provisional roles

UNSW's official attack GT has epoch start/end, family/subfamily, protocol, both IPs/ports, attack name/reference. The local normal event summary lacks per-packet negative truth. Its two sampled classic PCAPs are Linux cooked v1, microsecond, IPv4-heavy; existing capture normalization accepts this link type. Each check was **only the first 10,000 packets**. The two dates/chunks still need clock, parent, positive and benign joins. Nine published attack families do not imply native flow labels. Provisionally reserve UNSW for **independent external evaluation**, conditional on that pilot and use-term review.

GeNIS has 11 PCAPNG captures; the inspected captures use Ethernet and nanosecond timestamps. Its GT has 51 attack intervals with fractional epoch time and optional endpoint/protocol/port fields; 31 intervals omit source port, 21 destination port, 9 protocol, 2 destination IP. The GT file has no capture-ID or benign interval field. Its benign capture names and [authors' CyberRange/BUP account](https://pmc.ncbi.nlm.nih.gov/articles/PMC11986601/) support a focused negative-truth pilot, not blanket benign labeling inside attack captures. The benign admin capture passed a **complete 8,908-packet** scan. The SMB capture passed a **complete 112,746-packet** scan with 24 timestamp reversals; the 10,000-packet ICMP sample had 14. PCAPNG needs a future streamed, parity-checked conversion/adapter before native replay. Provisionally choose GeNIS for **primary development and temporal feasibility pilots**, conditional on alignment, scenario independence, parser coverage and native receipt evidence. The improved CIC CSVs are **additional tabular benchmarks**; legacy Parquet stays historical only. No dataset is scientifically admitted.

F0 (9) and F1 (20) require actual native retired-flow measurements. Raw UNSW and converted GeNIS may support them after IPv4, link and IAT exclusions are measured; improved CIC CSV columns are not substitutes. Binary and multiclass targets need independently justified positives, negatives and a frozen taxonomy. Capture/session-aware partitioning is unresolved. Genuine temporal LSTM remains blocked on receipt timestamps/ordinals, parent/session identity, repeated entity histories, causal splits and online/offline sequence parity. Public CSV row order is not a sequence. Existing `flow_features.v2` and the isolated Layer 1b worker are unchanged. Isolation Forest source/artifacts remain an optional historical baseline, with no retraining.

## Reproduce or resume

Run from `ml/`:

```bash
PYTHONPATH=src python -m intriqo_ml.research.dataset_qualification inventory
PYTHONPATH=src python -m intriqo_ml.research.dataset_qualification verify
PYTHONPATH=src python -m intriqo_ml.research.dataset_qualification inspect --max-packets 10000
pytest -q tests/unit/test_dataset_qualification.py
```

The default outputs are `research/manifests/dataset_inventory.json`, `dataset_integrity.json`, and `capture_inspection.json`. Re-running verification at the same output path reuses unchanged checksum receipts. For an expensive byte comparison, do one archive at a time, retaining its output for resume:

```bash
PYTHONPATH=src python -m intriqo_ml.research.dataset_qualification verify --dataset GeNIS --archive 1-packets.zip --hash-extracted --output research/manifests/genis_packets_byte_verification.json
PYTHONPATH=src python -m intriqo_ml.research.dataset_qualification inspect --full --dataset GeNIS --output research/manifests/genis_full_capture_inspection.json
```

Neither command above has been run. The `0-info.zip` byte comparison and full SMB scan were run separately; their receipts are `genis_info_byte_verification.json` and `genis_smb_full_inspection.json`. Full archive-member byte comparison of the remaining GeNIS/improved files and full packet scans of all captures remain incomplete. A local hash without a published source digest cannot establish source authenticity.

## Phase 2B prerequisites

1. Freeze archive/annotation digests, release and use terms, capture-parent identities and a small development-only pilot plan. Resolve UNSW clock/negative truth and GeNIS attack/benign joins with manual positive, partial and conflict audits.
2. Build a streamed GeNIS conversion adapter with timestamp/link/length parity and measured IPv4/parser/IAT loss; replay bounded raw pilots through the existing native extraction path only.
3. Record actual retired-observation receipt order and time, measure repeated entity histories, and draft capture/session chronological splits with label-blind overlap checks before sequence construction.
4. Admit each corpus only after native F0/F1 parity, label coverage, class/session support and exclusions meet a frozen protocol. Then begin the supervised model phase under the existing isolated architecture; keep test partitions sealed.
