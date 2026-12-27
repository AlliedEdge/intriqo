# Phase 6D handoff

**Decision** `NEW_DATA_REQUIRED`. Local GeNIS capture and annotation lineage does not establish trustworthy benign calibration and separately reserved independent evaluation. UNSW-NB15 remains laboratory evidence with the previously consumed diagnostic and February evaluation. The local CIC copies contain engineered tabular data and no packet input for native extraction. Phase 6D admitted zero independent calibration or final acquisitions. [Validation plan](INDEPENDENT_VALIDATION_PLAN.md) · [Admission decision](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06d/admission_decision.json)

The [threshold protocol](THRESHOLD_ROBUSTNESS_PROTOCOL.md) predeclares candidate policies, target support, fixed decisions and site-aware analysis. The [harness](../src/intriqo_ml/research/threshold_robustness.py) verifies manifest digests, site and ancestry isolation, label-free identity ledgers, float32 scores, A fusion parity and exact score/label row order. It freezes calibration cutoffs before final access, records one final claim per registered workspace plan, and writes hashable receipts. Custody of the manifest digests and truthful independence and label attestation remain prerequisites. The retrospective January and February outcomes were outside this exercise. [Inherited lock](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06d/frozen_artifacts.json) · [Phase 6C scope](PHASE_06C_HANDOFF.md)

## Synthetic verification

Three benign calibration acquisitions total 12,000 rows across two synthetic sites. Two final sites total 3,743 benign and 57 positive rows with six synthetic episode records, including two episodes without eligible positive rows. At 0.1% the pooled policy meets the calibration support rule and the maximum-per-acquisition policy withholds its cutoff. Both fitted policies run at 0.5% and 1%. The original has no cutoffs at 0.01% and 0.05%. Intervals are withheld with two final sites. These outputs exercise code paths for support, ties and independence without estimating real-network performance. [Synthetic run and receipt digests](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06d/synthetic_run.log)

The end-to-end synthetic exercise used about 148 MiB peak RSS, took about one second in the existing environment, and wrote approximately 1 MiB. The collection plan gives a separate real experiment storage and hardware estimate. All 36 targeted tests passed. A fresh run reproduced all 30 synthetic files and all four inventory and lock files byte-for-byte. The tests cover role leakage, site/lineage/source/interval aliases, duplicate identities, estimator eligibility, ties, degenerate support, episode counts, tampering and exclusive final claims. [Resource measurement](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06d/synthetic_resources.txt) · [Targeted test results](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06d/tests.txt)

## Reproduce in the existing research environment

Run from the repository's `ml/` directory. Use fresh output directories for the inventory and synthetic receipts.

```bash
ROOT=/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived
PY="$ROOT/phase_03a/env/bin/python"
REPRO="$(mktemp -d)"
export PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=4
"$PY" research/tools/phase06d_inputs.py --out "$REPRO/inventory"
"$PY" research/tools/phase06d_fixture.py --out "$REPRO/synthetic" --exercise
"$PY" -m pytest -q tests/unit/test_threshold_robustness.py tests/unit/test_benchmark_operating.py tests/unit/test_unsw_phase04d.py
"$PY" research/tools/phase06d_verify.py --out "$ROOT/phase_06d" --compare "$REPRO/synthetic"
```

## Input contract for future admitted data

Use the [synthetic fixture generator](tools/phase06d_fixture.py) and its output as a keyed example. A label-free plan registers each acquisition's role, site, capture interval, dependency lineage, raw capture digests, exact score producer contract and pinned admission and identity-ledger files. Use canonical globally distinct observation IDs. The native observation fingerprint binds canonical connection, exact endpoint times, lifecycle and float32 feature bytes. Annotation group identifiers are scoped to reviewed evidence. Store these in receipt order as Parquet strings `observation_id`, `fingerprint`, and `annotation_group`. The independent review attestation binds precisely that ledger and source scope with the checks documented in the validation plan.

Each role-specific bundle pins the plan, model lock, scoring contract, acquisition ledger, and two separate Parquets. Scores contain `observation_id`, `rf_cpu`, `xgb_cuda`, `lstm_l16`, `A` with float32 score columns. Labels contain `observation_id`, int8 `target`, and nullable string `episode_id`. The final bundle separately declares each independently documented episode relevant to the registered capture. This allows the evaluator to report episodes with no eligible native positives. Calibration bundles require explicit zeros in every target row and contain no attack episodes.

`python -m intriqo_ml.research.threshold_robustness fit` takes `--plan`, `--plan-sha256`, `--model-lock`, `--model-sha256`, `--artifact-root`, `--scores` and `--scores-sha256`. Give it the admitted calibration manifest as `--scores`. Record the resulting policy SHA-256 with the custodian. `evaluate` takes the same plan and lock, the final manifest and its independently recorded digest, plus `--policy-sha256`. The real lock in the derived folder is pinned to the original model files below `$ROOT`. Place new plan, admission, identity and scoring manifests in a custodian-controlled workspace. A real run needs new admitted evidence, a qualified score producer and its frozen outputs before using these commands.

All generated artifacts and code hashes are listed in the [artifact manifest](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06d/artifact_manifest.json). The phase ends at the blocked data gate. No real calibration, final scoring, model fitting or threshold deployment was performed.

