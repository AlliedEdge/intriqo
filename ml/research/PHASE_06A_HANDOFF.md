# Phase 6A handoff

**LIMITED_EVALUATION_ONLY.** The intact prefix provides **965,892** eligible observations with **913,965 benign** and **51,927 attack** labels across nine families. All targets passed identical receipt-order L1/L16 preparation and the online versus offline history check. The comparison found zero matching timestamped observation fingerprints or source annotation references with authorised January data. **31 targeted tests passed.** [Native dataset report](FEBRUARY_NATIVE_DATASET_REPORT.md) · [Evaluation manifest](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06a/evaluation_manifest.json)

The February acquisition was reserved for a frozen held-out evaluation within the UNSW-NB15 laboratory. The source gate retained chunks 1–26 and excluded chunk 27 after two parsers confirmed its truncated final packet record. The admitted source prefix contains 91,492,190 packets. Phase 2A structurally inspected 10,000 early records. Phase 4A accessed a small number of annotation rows while delimiting January. [Source qualification](FEBRUARY_SOURCE_QUALIFICATION.md)

The evaluation manifest SHA-256 is `495b5f5f4d25c2042c7ab4a48f039adc95ebbb10ce01b36cc745061f92140d67`. The first v2 receipt collector timed out after the engine completed, so the successful v2 retry used a 180-second drain allowance. The verified v1 replay and prepared capture were reused. The freeze is governed by the prospective Phase 6A protocol and the existing Phase 4D, 5B and 5C artifacts. The Phase 5C manifest matched the expected SHA-256 `2e94c138ba9ef337431a5d984e0d9b900013c28050d4cd664914303bc4083e1a`. Formal independent-network corpus admission remains **BLOCKED**. February prediction artifacts are absent from Phase 6A. [Qualification protocol](NATIVE_HELDOUT_EVALUATION_PROTOCOL.md)

## Reproduction

Run from `ml/` in the existing Phase 3A research environment. Copy the pre-access protocol to a fresh output directory. The Phase 6A generated source directory contains the independent chunk 27 parser and SHA receipts. Reproduce those with `capinfos -T -t -E -c -s -a -e -S -o -H` and `sha256sum` on the excluded PCAP. The former exits with an error on its truncated tail.

```bash
set -e
ROOT=/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived
OUT="$ROOT/phase_06a/reproduction"
PY="$ROOT/phase_03a/env/bin/python"
export PYTHONPATH=src
mkdir "$OUT"
cp "$ROOT/phase_06a/protocol.json" "$OUT/"
"$PY" -m intriqo_ml.research.unsw_february_scan "$OUT"
"$PY" -m intriqo_ml.research.unsw_february_replay index "$OUT"
"$PY" -m intriqo_ml.research.unsw_february_replay replay "$OUT"
"$PY" -m intriqo_ml.research.unsw_stage_dataset --stage-root "$OUT/replay" --index-root "$OUT/annotation_index" --output "$OUT/native" --february
"$PY" -m intriqo_ml.research.unsw_february_corpus "$OUT" --reference-only
"$PY" -m intriqo_ml.research.unsw_february_corpus "$OUT"
"$PY" -m pytest -q tests/unit/test_unsw_phase06a.py tests/unit/test_unsw_phase04a.py tests/unit/test_unsw_phase04b.py tests/unit/test_unsw_phase04c.py tests/unit/test_temporal_sequences.py tests/unit/test_phase_02b_pilot.py > "$OUT/tests.txt" 2>&1
"$PY" -m intriqo_ml.research.unsw_february_freeze "$OUT"
```

Phase 6B is a separate operation. Use only the exact eligible IDs and labels in the frozen manifest, the order-only sequence windows, the same backend and batches, and the previously frozen thresholds.
