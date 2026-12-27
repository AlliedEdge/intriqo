# Phase 7A runtime contract

`intriqo.shadow.v1` is an advisory observation of one retired native flow. All observations carry `RESEARCH_ONLY` and `shadow=true`. Only a row with `valid=true` has a decision. The component and combined scores are uncalibrated ranking signals.

## Frozen inference subset

The source pin for Phase 5C verified manifest SHA-256 is
`2e94c138ba9ef337431a5d984e0d9b900013c28050d4cd664914303bc4083e1a`.
The [loader](../src/intriqo_ml/shadow_bundle.py) follows its digest for `ensemble.json`, checks the role, schema, sequence, backend, candidate and operating point, then verifies the inference subset before tree deserialization. Only the five named runtime files beneath the configured artifact root are required. The verified directory separately supplies the manifest and ensemble configuration.

| Frozen dependency | Purpose |
| --- | --- |
| `phase_04d/rf_cpu/model.joblib` | CPU scikit-learn random forest |
| `phase_04d/xgb_cuda/model.ubj` | CUDA XGBoost with host float32 input |
| `phase_05b/lstm_l16/final.pt` | CUDA epoch-20 L16 weights |
| `phase_05b/lstm_l16/normalisation.npz` | Training-only mean, standard deviation and log columns |
| `phase_05b/protocol.json` | Bound checkpoint protocol |

Supply canonical absolute regular artifact paths in operator-controlled local storage. Each file has a 64 MiB limit. The loader refuses symlink paths and verifies bytes before use. Both tree loaders consume the checked memory buffers. The Torch child checks its own snapshots and loads with `weights_only=True`. The explicit interpreter is trusted executable configuration. The runtime opens neither scoring populations nor offline reference distributions. The loader validates the transitive inputs used by A, without walking unrelated manifest entries. A change to any pin requires a separate freeze.

`A = float32(mean_float64(rf, xgb, l16))` uses the existing Phase 5C fusion on three finite float32 positive-class scores in [0,1]. A true advisory means `A >= float32(0.38190826773643494)`. The operating point is the original `0.001` development budget. XGBoost uses the frozen host-input path. The backend checks the effective CUDA device and enforces both qualified package combinations. A failed CUDA requirement causes abstention. The controller never switches to a CPU substitute.

## Wire measurements and tensor

Accept complete bounded `flow_features.v1` or `flow_features.v2` records in file receipt order. The C++ flow table counts IP packet lengths and uses the first observed direction as forward. Retirement finalises counters. FIN and RST are counters. Flow identity and shutdown reason come from native metadata. Validate schema, fields, direction totals, flag evidence, lifespan, rates, means and v2 timing before projection. Byte totals must be positive and packet and byte counts must each fit the 2^53 projection bound. Reject missing, invalid, nonfinite or unrepresentable measurements and directional means above 65,535. Convert once to a finite nonnegative 19-element float32 vector. IAT, labels, timestamps, addresses, ports, IDs and export reason are excluded from model columns.

With `N` packets, `B` IPv4 bytes and `d` elapsed seconds from flow creation to the greatest observed timestamp, the immutable feature order is as follows. Rates at zero duration and the mean for an empty direction are zero by native convention.

| Positions, one based | Inputs and units |
| --- | --- |
| 1–3 | Elapsed seconds from flow creation to latest packet, N, packets per second |
| 4–6 | Smaller directional packet count / N, B / N, absolute directional byte difference / B |
| 7–8 | SYN including SYN+ACK, FIN, each divided by N |
| 9–10 | B, bytes per second |
| 11–12 | Smaller then larger of forward and reverse mean IPv4 bytes per packet |
| 13–16 | RST, initial SYN, SYN+ACK and ACK without SYN/FIN/RST, each divided by N |
| 17–19 | Ordered TCP handshake started, SYN+ACK seen, completed, as 0/1 |

[Shared formulas](../src/intriqo_ml/native_projection.py) · [Canonical ordered schema](../src/intriqo_ml/research/temporal_sequences.py) · [Native counters](../../engine/src/flow/flow_table.cpp)

## Causal history

One worker consumes one staging stream. Observation identity hashes engine UUID, flow ID, detector version and manifest pin. Duplicate reservations abstain before context admission. Ledger capacity defaults to 100,000 per file, configurable with `INTRIQO_ML_MAX_DEDUP_ENTRIES`. A full ledger abstains and breaks continuity. The shadow reservation stores −1 for a pending verdict and never becomes an operational event. A restart with that ledger suppresses earlier identities. Use a new ledger only for a deliberately independent replay.

Use the sorted canonical IPv4 pair across protocols and ports. Scope includes the engine UUID, gap epoch and shadow partition. A transition clears history. The sequence builder retains the current record and up to 15 prior admitted records per pair, evicting least recently used pairs above 10,000. It bounds in-memory identities at 500,000 with durable replay protection. Physical receipt ordinal determines order. A missing ordinal, bad record, ledger rejection or backend failure resets history. A shutdown flush scores in isolation and never warms another observation. The boolean mask selects the valid suffix. Pack it at the front of the L16 window, apply frozen log1p and normalisation, zero padded positions and supply the true length. Cold start means fewer than 16 valid steps.

Live context admits valid, unique local retirements without offline annotation matching, eligibility joins, embargoes or labels. Phase 5B research context used alignment, inclusion and partition constraints. A live worker has no age limit or packet-time ordering guarantee. Scores describe observations at retirement. Phase 7A makes no early-detection claim.

## Delivery and health

A valid line exposes receipt ordinal, opaque observation ID, context epoch, manifest digest, budget, threshold, candidate, configured backend, constituent scores, combined score, decision, sequence length, cold-start flag, validity, reason and worker processing milliseconds. The duration includes parsing, reservation and inference, excluding queue wait, staging and output flush. Invalid JSON carries its physical ordinal and a null native identity. An abstention carries a reason and null scores, combined score and decision. A failed inference may include the attempted length. A gap in advisory output can be a delivery loss even when inference history was continuous.

Each command uses a bounded reader and writer with default capacity 256 each. A supervised request has a 45-second default deadline, including model startup as a separate request. Status moves from starting to ready after warm-up, unavailable on backend failure and stopped or failed on exit. Follow mode checks the backend and reports payload-free counters at ten-second intervals. Require a live worker and fresh status together. Process termination can leave a stale file. Monitor received, written, unwritten, resets, evictions, backend restarts, capacity and overflow counters. Check process exit and final stats together. A failed run may contain earlier valid rows. Output flush is per line. At-most-once reservations precede inference, including on backend failure and writer overload. Failed rows stay reserved. Graceful signals stop intake and bound pending work. Hard power loss can interrupt local file writes.

[Startup](PHASE_07A_HANDOFF.md) · [Verification evidence](ML_INTEGRATION_TEST_REPORT.md)
