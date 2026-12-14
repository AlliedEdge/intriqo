# Research observation contract

Date: 2026-12-14. Proposed identifier: `intriqo.research.retired_observation.v1`. This is a sidecar research contract, not a replacement for `flow_features.v2` or an implemented collector.

## Alternatives and decision

| Approach | Scientific use | Prerequisites / limits | Decision |
|---|---|---|---|
| A: current retired flow plus causal history of retired flows | Post-retirement classification; LSTM models ordered inter-flow behaviour | Original stream order, grouping, availability receipts, repeated host-pair activity, fixed lifecycle configuration; cannot observe still-active flows | Initial recommendation, conditional temporal gate; current-only RF/XGB can precede LSTM |
| B: periodic active-flow snapshots in bounded windows | Decisions before retirement with a defined observation cadence | New engine observation/export semantics, snapshot identity, cadence and incremental/full-count rules, end-of-flow handling, timestamped truth and new version | Future study if bounded delay is required; outside Phase 1 and existing production contract |

A supports meaningful research without changing the C++ engine if a future research-side collector records actual receipt order/time. It does not support a claim about packet sequences or early detection. The present saved data alone does not establish meaningful deployable LSTM sequences.

## Verified timing evidence

`engine/src/features/flow_feature_record.cpp`, `FlowFeatureRecord::from_flow`, sets `timestamp = flow.last_seen`; serializer metadata contains first_seen/timestamp but no retirement, enqueue, file-write or receipt timestamp. `engine/src/features/flow_feature_record_v2.cpp` retains this metadata and adds measurements/timing/projection. `engine/src/pipeline/pipeline_impl.cpp::retire` exports after flow retirement. Its steady-clock aggregate measures generation cost, not per-observation availability.

`ml/src/intriqo_ml/ml_worker.py::MLWorker.run` queues `(record, line_number)`; inference timestamps and SQLite reservation times occur later. `ml/src/intriqo_ml/native_v2_eval/replay.py::replay_native_v2` waits for the subprocess to finish, then reads the completed file. Therefore **actual per-observation availability timestamps are not currently recorded in these paths**. Neither last_seen, inference time, file modification time nor capture start/end can substitute. Original file line order can preserve an observed export order, but cannot establish physical availability delays or age-bounded context. Concatenated metadata/features CSV order is not sufficient evidence even of that order.

## Proposed record and lifecycle

| Item | Contract |
|---|---|
| Flow identity | `(engine_instance_id, flow_id)` identifies one engine segment, not a durable connection; a tuple may recur after retirement |
| Observation identity | `(collection_run_id, stream_epoch, engine_instance_id, flow_id)` plus immutable record hash and stream position; one accepted retirement per segment. Duplicate delivery does not create a new observation |
| Capture/session identity | External manifest assigns sensor, capture ID, parent capture/session and PCAP hash; session boundaries cannot be inferred from engine UUID alone. Children of a capture remain one split group |
| Packet event times | `packet_first_at=metadata.first_seen`, `packet_last_at=metadata.timestamp`; raw PCAP retains individual packet times. Flow aggregates do not export packet sequences |
| Availability | Future collector stamps `received_at_utc`, `received_monotonic_ns` and strictly increasing `ingest_ordinal` when a complete line becomes visible, before inference-queue admission. Scope clocks to collector epoch. These define collector availability, an upper bound on earliest file visibility, not exact engine retirement time |
| Validation and prediction | Preserve receipt on rejected lines; only valid admitted records form model history. Record validation/queue outcomes, prediction start/completion and model version; require receipt ≤ prediction start ≤ completion on monotonic clock. All models use the same frozen receipt prefix |
| Retirement | idle_expired, capacity_evicted or shutdown_flush; final aggregate of this segment only, not TCP connection completion. FIN/RST do not themselves retire a flow. Idle retirement depends on engine maintenance/event progression, not an assumed `last_seen + timeout` timestamp |
| Configuration | Record engine build/hash, parser version, IAT policy, idle timeout, capacity, capture/replay mode, pacing, sink/worker bounds, interface and clock metadata. Native replay helper defaults to 1 s timeout; engine flow default is 60 s. Select one deployment-representative configuration before extraction |

Original wire bytes and record hash remain unchanged. Receipt metadata and labels live separately. `prediction_time` is when a model actually processes the retired target, not first/last packet time. Distinguish last-packet-to-decision delay from first-packet-to-decision delay; original live delays cannot be measured from current retrospective exports.

## Causal sequence rules

| Topic | Proposed rule |
|---|---|
| Grouping | `(sensor_id, session_id, stream_epoch, unordered pair of IPv4 endpoints)`; omit ports so repeated connections can share history. Endpoint keys are alignment/state metadata only. No asserted initiator or attacker role. NAT/shared addresses limit entity meaning |
| Order | Increasing `ingest_ordinal` within one collector epoch, equivalent to nondecreasing monotonic receipt order. This is chronology of available observations, not sorting by last_seen. Cross-sensor clocks/streams are not merged initially |
| Target and content | Current valid retired observation is final unmasked step; preceding steps are earlier available valid observations in the same group. Use only feature vectors, never historical labels or model decisions. Non-target unknown-label history may remain if validity/group/time pass; its label is not read |
| Length / stride | Candidate total lengths 1, 4, 8, 16, 32, including target; stride 1 gives one prediction per admitted target. Development chooses length; length 1 is mandatory ablation |
| Maximum context | Provisional ceiling 32 steps and 300 s of collector time; candidate age bounds 30/120/300 s. Drop older history before adding target. Final ceiling chosen on development with resource budget; no unlimited recurrent state |
| Cold start | Predict at every valid target using available prefix, even length 1; report performance by actual prefix length. No dropping short histories to improve results |
| Padding/masking | Conceptual tensor `(batch,time,features)`; left padding with zeros after training-only transforms plus an explicit mask/length. Zero is a valid native value and never identifies padding. Implementation may convert to right-padded packed prefixes while preserving order. Reset hidden state per window; use final valid output |
| Late observations | Append when actually received even if packet_last_at is older; never revise earlier windows or reorder retrospectively. Record lateness diagnostics and invalid-IAT exclusions; receipt lateness is distinct from out-of-order packets within a flow |
| Ties / bursts | Equal wall or monotonic timestamps break by ingest_ordinal, never label/flow ID. Shutdown burst order may reflect idle-index iteration, not behavioural timing; report by reason and ablate terminal bursts |
| Reset | Clear history on session/capture boundary, collector/engine restart, stream truncation/rotation with uncertain continuity, clock epoch change, split boundary, model/projection change, and idle context expiry. No cross-epoch monotonic subtraction |
| Bounded state | Proposed 10,000 group cap and 32 records/group, oldest last-receipt group evicted with counter; values are design candidates, not measured capacity. Evicted groups cold-start. Loss/invalid records are logged, never fabricated as zero-valued observations |
| Mixed labels | Sequence target is current segment label only, irrespective of past labels; no majority voting or “any attack” window relabelling. A target crossing conflicting ground-truth intervals is AMBIGUOUS and excluded from labelled metrics |
| Isolation | Assign all parent captures/sessions to partitions before windows. No observation serves as context across train/development/test boundaries. Start each partition cold; use whole-session assignment and purge any shared/overlapping capture content |

Unpaced offline replay receipt seconds measure computer replay speed, not historical network time. Such data may support a separately named order-only diagnostic, never the main age-bounded temporal experiment. The main experiment needs prospectively collected live receipts or a validated paced-replay protocol whose lifecycle/ordering/clock behaviour is shown to match the intended sensor. Do not synthesize availability as last_seen plus idle timeout. EOF/shutdown export bias and nondeterministic cross-run order must be measured, not hidden.

## Equal targets and comparisons

RF and XGBoost receive F0 or F1 for target `o`; LSTM receives the causal window ending at the same `o`, in the same feature order and target vocabulary. All probability outputs bind observation identity and class order; the ensemble may combine only predictions for the same target. IF independently scores that target. A missing model produces an explicit degraded/abstain result; any reduced-member ensemble needs separate validation and versioning.

Current-only tree versus historical LSTM comparisons test the combined architecture/information change. To isolate temporal contribution, also compare LSTM length 1, RF/XGB with deterministic summaries of the identical history (per-feature mean/std, last-minus-previous and valid count), and within-window history-order permutation with the target fixed. Summary features have a separate experimental projection, outside F0/F1. No model receives future observations or target labels.

## Temporal acceptance gate

Required before LSTM training: qualified PCAP/labels, durable receipt ledger and order, multiple independent sessions with sufficient repeated host pairs and class coverage, immutable lifecycle settings, and identical offline/online windows on fixtures containing ties, late arrivals, loss, cold starts and resets. Report prefix-length/context-age distributions from development only. Current controlled exports are tiny, segmented across captures and lack availability receipts; current CIC Parquet lacks verified flow chronology. Both fail this gate. If the gate remains unmet, defer LSTM and the three-member ensemble explicitly; do not reshape arbitrary CSV rows.
