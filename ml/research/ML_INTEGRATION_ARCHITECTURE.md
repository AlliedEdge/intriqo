# Phase 7A advisory architecture

The existing operator-run [file worker](../src/intriqo_ml/ml_worker.py) accepts an explicit `--shadow-ensemble` CLI switch. The default worker still uses its Isolation Forest configuration, loader and anomaly transport. The shadow branch runs before legacy environment and transport setup. Its sole result destination is a new local JSONL file. [Startup and recovery](PHASE_07A_HANDOFF.md) · [Runtime contract](ML_RUNTIME_CONTRACT.md)

## Boundaries

```text
C++ retirement callback ──► bounded native sink ──► local feature JSONL
       │                                                  │
       └─ deterministic detection and existing events     ▼
                                       bounded worker reader and input queue
                                                        │
                                       parser → ledger → receipt-order history
                                                        │
                                       one supervised scoring process
                                          ├─ RF CPU and CUDA XGB
                                          └─ local Torch child, CUDA LSTM-L16
                                                        │
                                       bounded writer queue → advisory JSONL
```

The C++ engine already exports an immutable record when a flow retires through idle expiry, capacity eviction or shutdown. Its asynchronous sink can drop exports without waiting on inference. The worker consumes a regular file independently. It has no engine RPC, capture privileges or control-plane delivery step. The existing transport sends operational anomaly events, and the incident service allows analyst links for those events. Shadow output has a separate schema, no event type and no automatic incident, policy or response consumer. [Engine options](../../engine/tools/engine_main.cpp) · [Sink](../../engine/src/transport/flow_feature_sink.cpp) · [Transport](../src/intriqo_ml/ml_transport.py) · [Incident linking](../../control-plane/src/intriqo/services/incident_service.py)

## Integration changes

- The worker reuses the bounded physical-line iterator, native parsers, path protections, SQLite identity ledger, signal conventions and payload-free status/stats publication. A verdict-free reservation uses a distinct detector and manifest namespace. The advisory branch needs one record for each processed receipt, including abstentions and below-cutoff scores. The original anomaly worker emits selected anomalies only.
- [Native projection](../src/intriqo_ml/native_projection.py) moves the audited no-IAT equations out of the offline audit. The research audit imports the same function. [The adapter](../src/intriqo_ml/shadow_worker.py) accepts v1 measurements directly and validated v2 measurements through the same v1 evidence type. The separate v2 timing projection stays outside the model.
- [The bundle loader](../src/intriqo_ml/shadow_bundle.py) pins the verified manifest and checks the configuration and inference artifacts. [The backend](../src/intriqo_ml/shadow_backend.py) reuses the research constituent implementation, candidate A fusion, effective sequence lengths, normalisation and LSTM worker. Its primary-only load path takes verified tree snapshots and rechecks L16 snapshots inside the Torch environment. The default research path still supports all constituents.
- One process group isolates native libraries and the Torch subprocess. The parent owns order, state, deduplication and output. Startup includes a synthetic warm-up and an XGBoost effective-device check. A timeout, process exit or failed response invalidates readiness and resets history. The next eligible attempt after five seconds starts cleanly. Follow mode also checks health during idle periods.

## Operating limits

Two bounded queues use the same capacity. Input overflow discards the newest receipt and resets context across the resulting ordinal gap. Output overflow discards a scored or abstained result and increments a separate counter. A failed writer stops intake. The local file is an at-most-once observation feed with explicit loss accounting. The ledger and JSONL flush are separate operations. A host failure between reservation and flush can leave an identity without output. Preserve the staging file, ledger, stats and engine counters for reconciliation.

The native export has no producer receipt sequence. Flow IDs are allocated before retirement and can arrive out of numerical order. An upstream loss that leaves no line is invisible to the adapter. Check engine drop, generation and write counters. Use a fresh file and worker session after a known upstream gap, rotation or truncation. One worker owns one append-only staging stream. Use private local directories, separate from operational event spools, with trusted application code, Python interpreters and runtime libraries.

The Phase 6D independent-data gate remains closed. Live receipt histories, grouping and site conditions differ from the research population. The device check and development fixtures establish limited implementation evidence. No operational detection-rate, false-positive-rate or latency guarantee follows. [Phase 6D handoff](PHASE_06D_HANDOFF.md)
