# CIC benchmark split protocol v1

Frozen 2026-12-16 before development row inspection or model fitting. Track A is a corrected CICIDS2017 **benchmark**; Track B native Intriqo admission remains `BLOCKED`. Same 2017 environment across days is a benchmark grouping, not independent deployment evidence.

| Group | Role | Access in Phase 3A |
|---|---|---|
| Monday, Tuesday, Wednesday | Training | Prepare, audit, fit |
| Thursday | Development validation | Prepare, audit, evaluate, early stopping |
| Friday | Sealed internal test | Filename/size only; no row or label access |
| CSECICIDS2018 improved | Reserved external evaluation | Prior schema knowledge only; no observations |

This follows the authors' documented weekly attack schedule. If Thursday has insufficient binary support, do not switch Friday into development; report a failed gate and use predeclared grouped development CV within Monday–Thursday as a later alternative. A random row split is never the primary evaluation.

Parse and quarantine attempted labels, invalid numeric rows and unexpected labels. Preserve all source metadata outside predictors. Use exact label-blind row fingerprints to detect duplicates, assigning all identical rows to one partition or removing cross-partition copies from both; conflicting labels for identical predictor/provenance identity are quarantined. Do not inspect Friday to select features, thresholds or hyperparameters. The final sealed test may be prepared and evaluated only in a later authorised phase. Validation prevalence remains untouched. Fit imputation/scaling on training only; no oversampling. All model comparisons use the same eligible rows and B0 feature contract. Save raw validation probabilities and 0.5-threshold labels; calibration and threshold optimisation are future work.
