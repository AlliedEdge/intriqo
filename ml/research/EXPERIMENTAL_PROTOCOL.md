# Experimental protocol and implementation plan

Date: 2026-12-14. Proposed protocol `intriqo.research.protocol.v1`; preregister its final data-dependent choices before sealed evaluation. This is a plan, not executed experiments. Primary target: binary retired-flow classification; primary supervised metric: macro F1, reported alongside operational benign false positive rate (FPR). See [RESEARCH_CHARTER.md](RESEARCH_CHARTER.md) for hypotheses.

## Data admission, partitions and contamination

1. Qualify raw packets, independent labels, negative truth, clocks, parser coverage and availability receipts using [DATASET_FEASIBILITY.md](DATASET_FEASIBILITY.md). Freeze an immutable manifest binding raw/annotation hashes, extraction settings, source commit and projection. Publish counts of rejected packets/records, lost features, ambiguous/unlabelled targets and eligible sessions, without treating exclusions as benign.
2. Assign whole parent captures/sessions to fit, development and final-test partitions before transforms/windows. Capture aliases, chunks, replays and corrected versions share one parent group. Use true capture/session intervals, not filenames alone, to enforce train-before-development-before-test. Put overlapping sessions into the same chronological block or exclude boundary groups under a frozen rule. Do not divide a session to manufacture class coverage.
3. Split development into chronological, disjoint HPO/model-selection, calibration and threshold/fusion-selection groups where sample support permits. Reserve a final untouched internal time block and an entirely external corpus. If independent groups cannot support these roles, reduce experiment complexity/use nested group-time validation, or declare the claim infeasible. No fixed percentages can solve insufficient class/session support.
4. Require no capture/parent/PCAP hash, source annotation identity or native observation identity across partitions. Audit raw packet/content overlap across different file hashes, repeated exports, exact label-blind normalized rows and near duplicates before fitting. A feature-vector collision alone can represent distinct genuine flows: report collisions rather than indiscriminately remove them. Apply a frozen identity/content policy, independent of labels; quarantine conflicting labels. Apply rules consistently across partitions and log changes before locking splits.
5. Build windows only within a partition and session, from causal availability order. No validation/test window uses training context, and no fit window uses future contexts. Whole-session grouping is the principal overlap control; if a later experiment permits within-session time blocks, purge shared observations/packet intervals and embargo at least the maximum context bound, with a separately versioned protocol. Do not carry recurrent state across boundaries.

Historical test receipts/configuration are already visible locally. Existing tested splits are historical baselines, not a newly pristine confirmatory holdout. Record who accessed bytes, labels, integrity summaries, scores and model-selection statistics separately. An automated identity-only contamination gate may validate sealed membership without exposing final labels/statistics to model developers. A verifier reading test rows cannot truthfully claim no test-data access.

## Label support and missing classes

Freeze source labels, binary map, multiclass vocabulary/order, annotation status and shared external map from authority/development evidence. Never assume identical names mean identical families. Binary fitting requires benign and attack examples in independent training sessions; the current six-benign-only split fails this requirement.

For multiclass, a class absent from fitting cannot be a supported closed-set prediction class. Withhold it as an explicitly unknown-family challenge or defer that multiclass experiment; do not move its final-test samples into training. Classes present in fit but absent from calibration use only a preregistered calibrator valid for available support, or defer that class-probability claim; do not invent class-specific calibration. Classes missing from a validation fold cannot silently remove hard classes from the selection objective. If necessary use a simpler binary study or a coarser taxonomy justified before testing.

Report per-split class/session support. On evaluation, classes in the frozen supported vocabulary with zero true and predicted support have undefined class F1/recall; report N/A and the supported-class macro denominator. Also report a conservative fixed-vocabulary macro F1 with zero for zero-support entries and explicit convention, so different split class coverage cannot inflate claims. Recall is N/A with no true positives available; F1 is zero when true support exists but the class is never correctly predicted. Unknown-family attacks still count as ATTACK for defensible binary detection and are reported separately from closed-set multiclass. If no benign or no attack examples exist, relevant FPR/AP/AUC metrics are N/A; that split cannot establish the corresponding operational claim.

## Training, selection and fair comparison

Fit all scalers, transforms, imputers (if ever separately justified), feature selection, class weights and resampling solely on each training fold. Native F0/F1 reject missingness rather than impute. Use unweighted representative evaluation distributions. Compare no class weighting versus training-only class weighting; any balanced sampling is within fit groups and never across time/partitions. Avoid synthetic interpolated LSTM windows; class weighting is the initial candidate. Report both original and sampled prevalence.

Use majority/prior and regularised logistic baselines, RF, XGBoost and gated genuine LSTM. Keep target observation IDs, feature set, labels, development folds, tuning budget and scoring policy identical. Allow model-appropriate train-only scaling. Report trial counts, failed trials, hardware and both trial/compute budgets. HPO uses forward group-time folds entirely inside development-eligible data, never random overlapping-row folds or test performance. Fix search spaces and selection/tie rules in a manifest; publish all trials, including failures. Confirm F0/F1 on identical eligible cohorts; additionally report differing coverage, if any.

Use seeds 17, 42, 73, 101, 137 as proposed repeated training/search seeds; fix chronological partitions across seeds and publish actual RNG/backend/thread/determinism settings. Seeds quantify algorithm variation, not independent traffic populations. Do not pick the best final-test seed. Lock a seed aggregation/model-selection rule using development evidence. The current environment/dependency declarations are not a verified reproducible lock.

## Ensemble and calibration without leakage

Start with equal soft voting over class-aligned probabilities, then development-selected fixed weights. IF stays separate. Fit a simple stacking meta-model only on out-of-fold base predictions: each OOF row must come from a base model and its preprocessing/HPO/calibration trained without that row, its session or its future. Use forward group-time OOF blocks; earliest blocks lacking training support produce no OOF rows. If nesting is infeasible, reserve disjoint meta-training groups and disclose reduced training data rather than use in-sample predictions.

Calibrate base models using grouped forward OOF or disjoint earlier calibration groups; a base prediction cannot be calibrated using its own target label. Freeze base calibrators before generating meta-training predictions. Ensemble calibration, if needed, uses a further disjoint later group, not meta-training rows. Budget independent groups for final threshold/weight selection, or simplify to fixed voting when support is inadequate. Final base refitting and OOF-to-final distribution shift require a frozen recipe; assess on development only.

Candidate calibration is sigmoid/temperature scaling; isotonic only when independent calibration support justifies it. Choose by held-out log loss/Brier and reliability, not final F1. Labels are class probabilities only after validated calibration; IF's negative score_samples and current categorical confidence are not probabilities. Publish class order, calibrator parameters/version, training groups, reliability bins and treatment of zero probabilities for log loss.

Choose the attack threshold on threshold-selection groups under a deployment-owner-defined benign FPR budget, with deterministic tie rules. No supplied evidence establishes that budget; it is a Phase 2 decision. Select macro F1 among feasible candidates; if none qualifies, report infeasibility rather than relax the budget using test results. Multiclass uses frozen argmax or a separately validated reject rule, plus an explicit attack-versus-benign operating threshold. IF uses benign-only fitting and a separate benign-calibration quantile/FPR threshold; attack validation may assess performance but must not be required to fit a purported unsupervised detector. Held-out attack families are absent from every fitting/selection/calibration role.

## Locking and evaluation

Freeze feature/preprocessing/label/sequence contracts, split hashes, model parameters/weights, seed recipe, calibrators, operating thresholds, missing-member/abstention behaviour and resource limits before final scoring. Save immutable packages and development selection receipts. Evaluate the sealed internal and independent external sets under that lock; do not recalibrate externally for the primary transfer result. Later adaptation is a separately labelled study with new untouched data. Test surprises produce limitations or a new development cycle/new holdout, never retrospective tuning hidden as final evaluation.

| Metric | Binary application | Multiclass application |
|---|---|---|
| Macro F1 (primary), precision/recall/F1 and confusion matrix | Mean BENIGN/ATTACK F1; report both classes and attack-positive F1 separately | Macro over explicit supported vocabulary with missing-class conventions above; per-family recall mandatory |
| Operational FPR | FP attack alerts / truly benign targets at locked threshold; report counts and false alerts per sensor-hour with time coverage | Any attack prediction on benign / benign; also attack-vs-benign threshold result where used |
| Balanced accuracy / MCC | Mean sensitivity/specificity; binary MCC with undefined cases disclosed | Macro recall; generalized multiclass MCC |
| Average precision / ROC AUC | Attack-positive AP from continuous attack score, ROC AUC secondary; no PR trapezoidal substitution | One-vs-rest AP/AUC per supported class and macro with denominator/support; absent positive/negative support → N/A |
| Calibration | Log loss, binary Brier, fixed-bin ECE and reliability diagram | Multiclass log loss, summed class Brier (state convention), top-label/classwise ECE and reliability |
| Efficiency / coverage | Applies to every model, IF and fusion: training time, artifact bytes, warm/cold inference, CPU, RSS, queue/drop/abstention/invalid rates | Same, with per-class coverage where meaningful |

For IF report anomaly score convention, attack AP, attack recall/FPR at its own locked threshold and withheld-family results; do not report anomaly-score calibration as class-probability calibration. Operational rates need representative benign sessions and prevalence; a single benign flow cannot establish a stable FPR. Include end-to-end first/last-packet-to-decision delay, collector/queue/scoring/delivery components, p50/p95/p99, sustainable target rate, state occupancy and reset/overflow behaviour. Report hardware, cores/threads, workload, window length, batch size, warm-up and repetitions. Do not equate accelerated replay/batch throughput with live NIC capacity or process peak RSS with model-only memory.

## Uncertainty, ablation and reporting

Use paired cluster bootstrap over independent parent sessions (hierarchical site/day then session if needed), preserving entire correlated sequences and shared target IDs. Proposed 2,000 resamples and 95% intervals; freeze RNG and CI construction. Distinguish pooled target-weighted metrics from session-balanced averages. Report missing-class bootstrap replicates and effective group count; with too few independent groups, descriptive ranges replace unsupported precise inferential claims. Pair comparisons on the same resampled groups; handle multiple confirmatory RQs with a frozen multiplicity procedure (proposed Holm) and report effect sizes, not only significance. Cross-seed variation and traffic-group uncertainty are separate quantities.

Required ablations: F0/F1 and redundant/count/flag/handshake extensions; LSTM length 1 versus history, lengths/age bounds and target-fixed history permutation; equal-history tree summaries; calibration on/off; each member removed from ensemble; static voting versus stacking; unknown-family withholding; cold starts, shutdown/eviction strata and native-compatible cross-environment evaluation. Any adaptive weighting is optional with causally available feedback only.

Publish every preregistered experiment, negative/ambiguous result, exclusion and failed gate. Discuss prevalence shift, unknown truth, parser exclusions, label-alignment selection bias, retirement delays and generator correlations. Scope claims to evaluated environments; no fabricated references, novelty or arbitrary accuracy threshold.

## Minimal future module structure and reuse

Existing `ml/src/intriqo_ml/` contains strict feature validators, `datasets/`, `native_v2_eval/`, experimental IF trainers under `models/`, `inference_v2.py`, `ml_worker.py`, transport and heuristic attack classification. Top-level training/evaluation/preprocessing/models directories are placeholders, not evidence of trainers. `ml/pyproject.toml` declares common numerical/sklearn tools and optional torch/ONNX; XGBoost is not declared. No dependency changes are made here.

| Disposition | Future action |
|---|---|
| Reuse | Strict v2 parsing/projection, native replay entry point, manifest hashes, conservative alignment statuses and capture/parent split checks; qualify each for general data |
| Preserve historical baseline | IF v1/v2 source, saved artifacts/receipts and legacy three-feature CIC experiments; never overwrite them as the supervised baseline |
| Extend later | Add research-only observation receipt/provenance, configurable label qualification and split/contamination checks, training-only transform recipes |
| Refactor later | Separate experiment-specific fixed 26-row verifier from reusable integrity validation; correct access-receipt semantics. A future versioned package loader and delivery/cursor reliability work require their own scoped implementation |
| Implement from scratch | RF/XGB supervised trainers, causal window builder/LSTM, calibrated class-aligned fusion/OOF stacking, grouped evaluation/HPO/uncertainty harness |

Proposed research-only additions inside the existing package (not created in Phase 1):

```text
ml/src/intriqo_ml/research/
  contracts.py       # sidecar identity, labels, projections and config versions
  corpus.py          # qualified manifests, alignment, splits, contamination
  observations.py    # receipt ledger and ordered replay adapter
  sequences.py       # bounded causal windows, masks, resets
  train.py           # RF/XGB/LSTM/independent IF dispatch and train-only transforms
  ensemble.py        # OOF predictions, calibration, voting/stacking
  evaluate.py        # metrics, grouped intervals and resource receipts
  run.py             # minimal CLI and immutable experiment manifests
ml/configs/research/ # declarative experiments (future)
ml/tests/research/   # causal/parity/partition checks (future)
```

Use existing NumPy/pandas/sklearn/joblib and plain JSON manifests where adequate; evaluate XGBoost and one temporal backend only during an authorised implementation phase. No experiment server/framework is necessary initially. Production worker imports no research training module; offline training exports immutable versioned packages. Preserve the isolated Layer 1b file/worker boundary. Present pinned IF loader cannot accept new classifiers unchanged (`ml/src/intriqo_ml/inference_v2.py::LockedArtifactLoader.load`); future integration is a separate gate, not a promise of drop-in compatibility.
