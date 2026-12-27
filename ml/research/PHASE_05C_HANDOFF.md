# Phase 5C handoff

Phase 5C froze an executable advisory ensemble. Its predeclared primary is the equal-weight mean of the native sklearn RF, CUDA XGBoost, and CUDA LSTM-L16 at the 0.1% benign budget. On 74,058 benign targets it flagged 74 at a float32 cutoff of 0.38190826773643494, an empirical FPR of 0.099922%. The configuration contains five candidates and three operating points each. [Training report](ENSEMBLE_TRAINING_REPORT.md) · [Frozen manifest](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_05c/verified/manifest.json)

B and E have disjoint chronological supports of 17,235 early reference rows and 18,634 later threshold rows. Retaining complete original context left zero later rows. The protocol's rebuild option resolved that failure by resetting the retained contexts independently after the same embargo and group exclusions. All 74,058 original histories and all four original saved score vectors were verified against the CUDA inference path. The integrated scoring path reproduced the primary on every benign row. CPU differences affected a few threshold decisions, and batch-size effects were assessed separately. [Artifact report](ENSEMBLE_ARTIFACT_REPORT.md) · [Verification manifest](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_05c/verified/verification_manifest.json)

**RESEARCH_ONLY.** Formal native corpus admission and the Phase 5A grouped attack validation gate remain **BLOCKED**. These are within-acquisition benign selection results. Earlier evaluation deviations and the consumed Phase 4D diagnostic status carry forward. Phase 5C ends at the operating-point freeze.

## Reproduce

Run from `ml/`. Set a fresh output directory under the generated artifact root. The environment variable for the data root locates the verified, existing Phase 4D and 5B environments and artifacts.

```bash
export INTRIQO_PHASE05C_DATA_ROOT=/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived
export INTRIQO_PHASE05C_ROOT="$INTRIQO_PHASE05C_DATA_ROOT/phase_05c/reproduction"
export PYTHONPATH=src OMP_NUM_THREADS=4 OPENBLAS_NUM_THREADS=1
PY="$INTRIQO_PHASE05C_DATA_ROOT/phase_03a/env/bin/python"
mkdir "$INTRIQO_PHASE05C_ROOT"
cp "$INTRIQO_PHASE05C_DATA_ROOT"/phase_05c/protocol*.json "$INTRIQO_PHASE05C_ROOT/"
"$PY" research/tools/phase05c_prepare.py
"$PY" research/tools/phase05c_reload.py
"$PY" research/tools/phase05c_freeze.py
"$PY" research/tools/phase05c_benchmark.py
"$PY" -m pytest -q tests/unit/test_native_ensemble.py tests/unit/test_temporal_sequences.py tests/unit/test_unsw_phase04d.py > "$INTRIQO_PHASE05C_ROOT/tests.txt" 2>&1
"$PY" research/tools/phase05c_verify.py
```

For Python use, load `intriqo_ml.research.ensemble_runtime.NativeScorer(directory, expected_manifest_sha256)` as a context manager in the Phase 3A environment. Its `score(records, kind="A", budget="0.001")` consumes up to 512 prequalified records in receipt order. Each record provides `observation_id`, `session`, `epoch`, `partition`, `ordinal`, `schema` (the ordered F1-no-IAT names), `features` (19 finite nonnegative float32 values), `src_ip` and `dst_ip`. Set `shutdown=True` for an isolated terminal observation. The result exposes per-model scores, the combined score, advisory decisions, threshold, lengths and fingerprint provenance. Supply one scorer per independent stream. Match the calibration batch size and grouping where practical. Invalid input or inference failure invalidates that scorer instance.
