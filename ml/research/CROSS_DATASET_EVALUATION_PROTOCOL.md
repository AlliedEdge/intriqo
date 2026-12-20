# Corrected CICIDS2017 to CSECICIDS2018 evaluation protocol

**Phase 3C decision: NOT YET QUALIFIED.** No CSECICIDS2018 observation values, score distributions, labels, or model outputs were accessed. The Phase 2A inventory found matching 91-column headers in the two improved releases, and local 2018 files are structure verified against their ZIP by member name and size. That is insufficient to assert 43-feature semantic parity or external generalisation.

The authors present both corrected releases and their [fixed CICFlowMeter tool](https://intrusion-detection.distrinet-research.be/CNS2022/Tools_Documentation.html). The tool changes TCP FIN/RST termination, timestamp handling and ICMP support. Their [2018 correction notes](https://intrusion-detection.distrinet-research.be/CNS2022/CSECICIDS2018.html) describe additional label repairs and attempted categories. A common tool lineage is plausible, but the exact executable commit, options, flow timeouts, per-field numeric encoding and missing-value conventions of these local CSVs are not pinned. The [Phase 2A inventory](DATASET_QUALIFICATION.md) establishes header compatibility only.

## Per-feature compatibility ledger

Codes: **H** = identical header reported in the earlier inventory; **N** = nominal unit implied by the corrected 2017 contract and common tool terminology; **U** = not verified for 2018; **NA** = no forward/backward role but flow segmentation still matters. Every B0/B1 predictor remains **BLOCKED for external scoring** until the U fields are resolved. In the table, `definition`, `extraction`, `numeric` and `missing` refer to cross-release equivalence, not whether the 2017 field is defined.

| Set | Predictor | Nominal unit | Direction/flow semantics | Definition | Unit parity | Extraction build/method | Numeric representation | Missing/sentinel behaviour |
|---|---|---|---|---|---|---|---|---|
| B0 | `Flow Duration` (H) | µs | NA; flow segmentation U | U | N; exact U | U | U | U |
| B0 | `Total Fwd Packet` (H) | count | Fwd U | U | N; exact U | U | U | U |
| B0 | `Total Bwd packets` (H) | count | Bwd U | U | N; exact U | U | U | U |
| B0 | `Total Length of Fwd Packet` (H) | bytes | NA; flow segmentation U | U | N; exact U | U | U | U |
| B0 | `Total Length of Bwd Packet` (H) | bytes | NA; flow segmentation U | U | N; exact U | U | U | U |
| B0 | `Fwd Packet Length Mean` (H) | bytes | Fwd U | U | N; exact U | U | U | U |
| B0 | `Bwd Packet Length Mean` (H) | bytes | Bwd U | U | N; exact U | U | U | U |
| B0 | `Flow Packets/s` (H) | packets/s | NA; flow segmentation U | U | N; exact U | U | U | U |
| B0 | `Flow IAT Mean` (H) | µs | NA; flow segmentation U | U | N; exact U | U | U | U |
| B0 | `Flow IAT Std` (H) | µs | NA; flow segmentation U | U | N; exact U | U | U | U |
| B0 | `Fwd IAT Mean` (H) | µs | Fwd U | U | N; exact U | U | U | U |
| B0 | `Bwd IAT Mean` (H) | µs | Bwd U | U | N; exact U | U | U | U |
| B0 | `FIN Flag Count` (H) | count | NA; flow segmentation U | U | N; exact U | U | U | U |
| B0 | `SYN Flag Count` (H) | count | NA; flow segmentation U | U | N; exact U | U | U | U |
| B0 | `RST Flag Count` (H) | count | NA; flow segmentation U | U | N; exact U | U | U | U |
| B0 | `ACK Flag Count` (H) | count | NA; flow segmentation U | U | N; exact U | U | U | U |
| B0 | `PSH Flag Count` (H) | count | NA; flow segmentation U | U | N; exact U | U | U | U |
| B0 | `Down/Up Ratio` (H) | dimensionless | Fwd/Bwd ratio U | U | N; exact U | U | U | U |
| B1 extra | `Fwd Packet Length Max` (H) | bytes | Fwd U | U | N; exact U | U | U | U |
| B1 extra | `Fwd Packet Length Min` (H) | bytes | Fwd U | U | N; exact U | U | U | U |
| B1 extra | `Fwd Packet Length Std` (H) | bytes | Fwd U | U | N; exact U | U | U | U |
| B1 extra | `Bwd Packet Length Max` (H) | bytes | Bwd U | U | N; exact U | U | U | U |
| B1 extra | `Bwd Packet Length Min` (H) | bytes | Bwd U | U | N; exact U | U | U | U |
| B1 extra | `Bwd Packet Length Std` (H) | bytes | Bwd U | U | N; exact U | U | U | U |
| B1 extra | `Flow Bytes/s` (H) | bytes/s | NA; flow segmentation U | U | N; exact U | U | U | U |
| B1 extra | `Flow IAT Max` (H) | µs | NA; flow segmentation U | U | N; exact U | U | U | U |
| B1 extra | `Flow IAT Min` (H) | µs | NA; flow segmentation U | U | N; exact U | U | U | U |
| B1 extra | `Fwd IAT Std` (H) | µs | Fwd U | U | N; exact U | U | U | U |
| B1 extra | `Fwd IAT Max` (H) | µs | Fwd U | U | N; exact U | U | U | U |
| B1 extra | `Fwd IAT Min` (H) | µs | Fwd U | U | N; exact U | U | U | U |
| B1 extra | `Bwd IAT Std` (H) | µs | Bwd U | U | N; exact U | U | U | U |
| B1 extra | `Bwd IAT Max` (H) | µs | Bwd U | U | N; exact U | U | U | U |
| B1 extra | `Bwd IAT Min` (H) | µs | Bwd U | U | N; exact U | U | U | U |
| B1 extra | `Packet Length Min` (H) | bytes | NA; flow segmentation U | U | N; exact U | U | U | U |
| B1 extra | `Packet Length Max` (H) | bytes | NA; flow segmentation U | U | N; exact U | U | U | U |
| B1 extra | `Packet Length Mean` (H) | bytes | NA; flow segmentation U | U | N; exact U | U | U | U |
| B1 extra | `Packet Length Std` (H) | bytes | NA; flow segmentation U | U | N; exact U | U | U | U |
| B1 extra | `FWD Init Win Bytes` (H) | bytes or sentinel | Fwd/Bwd U | U | N; exact U | U | U | U |
| B1 extra | `Bwd Init Win Bytes` (H) | bytes or sentinel | Fwd/Bwd U | U | N; exact U | U | U | U |
| B1 extra | `Active Mean` (H) | µs | NA; flow segmentation U | U | N; exact U | U | U | U |
| B1 extra | `Active Std` (H) | µs | NA; flow segmentation U | U | N; exact U | U | U | U |
| B1 extra | `Idle Mean` (H) | µs | NA; flow segmentation U | U | N; exact U | U | U | U |
| B1 extra | `Idle Std` (H) | µs | NA; flow segmentation U | U | N; exact U | U | U | U |

Packet length conventions, IAT clock precision and zero/negative sentinel handling are particularly consequential. The Fwd/Bwd designation depends on which endpoint starts the flow; equal column names do not prove equal direction assignment. The current model input contract is finite `float32` and quarantines invalid values without imputation or clipping. No assumption may be made that 2018's source numeric formatting, float32 overflow rate, or missing/`Infinity` encoding matches 2017. `FWD Init Win Bytes` and `Bwd Init Win Bytes` additionally need an exact sentinel definition.

## Predeclared gate for a later 2018 run

1. **Source and exporter provenance.** Pin the local 2018 archive SHA-256, any published digest, exact ten-member inventory, date/parent mapping, author release revision, and the corrected CICFlowMeter commit and command/configuration for both releases. The currently known local ZIP agreement is not independent authentication. If exact extractor provenance is unavailable, record that gap before deciding whether a limited exploratory score comparison is permissible; do not call it a validated external test.
2. **Feature contract.** For each ledger row, obtain a versioned code or author definition for the numerator, denominator, unit, flow start/end, direction, timeout, active/idle threshold, floating-point format and sentinel/missing handling. Compare exact source headers and finite conversion under a frozen parser. Where raw traffic or tool fixtures are available, use tiny protocol/edge-case fixtures to verify the field semantics. Do not infer compatibility from similar marginal distributions. Require all 43 B1 fields for XGB300 B1 and all 18 B0 fields for RF200 B0; a failed field blocks its model rather than causing ad hoc imputation or reselection.
3. **Label taxonomy.** Freeze an exact 2018 benign, non-attempted attack and ` - Attempted` allowlist from the release documentation **before reading 2018 labels**. Validate `Attempted Category` meaning and exclusions, including 2018-specific corrections documented by the authors. Unknown labels fail the gate. The Friday taxonomy amendment in Phase 3C shows why a generic suffix rule alone is not a complete exact allowlist.
4. **Parent separation.** Identify each dated capture/session and any repeated PCAP/export ancestry. Do not treat ten files as ten independent networks or split flow rows randomly. Freeze the evaluation parent set and a label-blind duplicate policy before access. Report per-parent and per-attack-family support; if class support is inadequate, do not report pooled metrics as conclusive.
5. **One-time scoring.** Only after gates 1–4 pass, verify source bytes, prepare the selected parents once, and apply the exact Phase 3B fitted models, ordered feature contracts and Thursday-frozen thresholds without refit, calibration or adaptation. Calculate independent tie-aware AP and the Phase 3C metric set, FPR-budget failures, ECE with 15 equal-width bins, exclusions and per-subtype recall. Distinguish same CIC ecosystem transfer from independent network generalisation. Mark each evaluated parent consumed; never use it for threshold selection afterward.

No CSECICIDS2018 model evaluation was performed in Phase 3C. Its role remains a reserved conditional evaluation candidate, not proof of external validity.
