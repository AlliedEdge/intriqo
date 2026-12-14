# ML integration contract

Audit date: 2026-12-14. Source commit: `c488c2979a9677c6d1159c4d176f756d86878bb8`. Static inspection; historical results are not current test execution.

## Transport and schemas

The engine does not call a model RPC and receives no ML response. It optionally appends one schema-selected JSON record per retired flow to a bounded regular-file JSONL sink. The independent Python worker tails/reads v2 only. `ml_worker.py:78–156` handles physical line limits and partial lines; `flow_features_v2.py:140–174` validates the wire record. This is local file transport, not FIFO, REST feature scoring, shared-memory IPC or embedded Python.

Input envelope is `schema_version`, `metadata`, `measurements`, `timing`, `features`. V1 has `features` native measurements; v2 keeps those under `measurements` and uses nine projected inputs. Strict field order for vectorisation is in report 02; JSON object order itself is irrelevant. Source paths: C++ serializer `flow_feature_record.cpp:217–257`, v2 serializer `flow_feature_record_v2.cpp:47–96`, Python projection `flow_features_v2.py:224–228`.

The scorer returns `MLDetectionResult` containing detector/model version, engine/flow IDs, anomaly score, threshold, anomaly bool, feature schema, inference time and model/threshold hashes (`inference_v2.py:350–379`). Worker emits only anomalies as SecurityEvent objects, enriching with heuristic attack type and categorical confidence (`ml_worker.py:367–387,556–605`). There is no implemented `ML_CLASSIFICATION` producer/typed consumer. The API's arbitrary nonblank event_type can store such a string, but does not implement its semantics.

## Sanitized source-derived examples

The following is a constructed valid-shape two-packet UDP flow, not captured traffic or an executed prediction. Timestamps/addresses/identities are illustrative. N=2, B=80, D=1, one packet each direction; one IAT gap means std=0.

```json
{"schema_version":"flow_features.v2","metadata":{"engine_instance_id":"00000000-0000-4000-8000-000000000001","flow_id":"1","first_seen":"2026-12-14T00:00:00.000000000Z","timestamp":"2026-12-14T00:00:01.000000000Z","export_reason":"idle_expired","network":{"src_ip":"192.0.2.1","dst_ip":"198.51.100.2","src_port":40000,"dst_port":53,"protocol":"UDP"}},"measurements":{"packet_count":2,"byte_count":80,"duration_seconds":1.0,"bytes_per_packet":40.0,"packets_per_second":2.0,"bytes_per_second":80.0,"fwd_packet_count":1,"rev_packet_count":1,"fwd_byte_count":40,"rev_byte_count":40,"syn_count":0,"fin_count":0,"rst_count":0,"initial_syn_count":0,"syn_ack_count":0,"ack_count":0,"tcp_handshake_started":false,"tcp_syn_ack_seen":false,"tcp_handshake_completed":false},"timing":{"policy":"capture_order_nondecreasing_population.v1","gap_count":1},"features":{"duration_seconds":1.0,"packet_count":2,"packets_per_second":2.0,"minor_direction_packet_fraction":0.5,"mean_ipv4_packet_bytes":40.0,"ipv4_direction_byte_imbalance":0.0,"syn_packet_fraction":0.0,"fin_packet_fraction":0.0,"flow_iat_std_seconds":0.0}}
```

Output template derived from `_event_payload`; placeholders deliberately avoid inventing a model prediction:

```json
{"event_id":"<uuid5 derived from engine|flow|detector|model hash>","event_type":"ML_ANOMALY","severity":"<heuristic severity>","timestamp":"<inference UTC time>","source_address":"192.0.2.1","destination_address":"198.51.100.2","description":"<heuristic description>","details":{"detector":"isolation_forest_v2","detection_source":"ML","attack_type":"<heuristic label>","confidence":"<HIGH|MEDIUM|LOW>","result":{"detector":"isolation_forest_v2","model_version":"controlled-v2/isolation-forest-v2","engine_instance_id":"00000000-0000-4000-8000-000000000001","flow_id":"1","anomaly_score":"<actual finite model score>","threshold":0.5153855054112947,"is_anomaly":true,"feature_schema_version":"flow_features.v2","inference_timestamp":"<UTC time>","model_sha256":"<verified model hash>","threshold_sha256":"<verified threshold hash>"}}}
```

Score placeholder must be a JSON number in a real payload. There is no engine response. Optional HTTP POST `/api/v1/events` expects status 201 and echoed event fields, plus server `ingested_at` and linked IDs. Duplicate example: `{"error":{"code":"DUPLICATE_EVENT","message":"..."}}` with HTTP 409. Transport then GETs the ID and verifies matching details/time before acknowledging duplicate (`ml_transport.py:196–311`).

## Isolation, backpressure and failure

Default worker queue 256; overflow drops rather than blocking producer. Follow poll default 0.05 s; shutdown default 30 s; no hard per-call sklearn execution cancellation. Inference/delivery use a consumer thread; a slow HTTP call reduces drain rate. SQLite WAL/FULL ledger cap defaults 100000, non-evicting, primary key engine/flow/detector/model hash. Reserve occurs before output and send: crash-after-reserve and delivery failure permanently suppress replay under that identity. This is at-most-once decision reservation and best-effort delivery, not exactly-once or durable event outbox. Ledger also stores benign decisions and eventually stops admitting new ones. Input rotation/truncation/cursor recovery is not a durable stream protocol.

HTTP timeout default 5 s, max attempts default 1 (configurable 1–5); bounded transient retry on request failures, 408/425/429/5xx; no redirect following, response body cap 64 KiB. Missing artifacts/disabled worker do not silently fabricate predictions. Inference failure degrades detector and needs operator/process recovery. Feature-stream failure is isolated from rule detection; rule event-sink failure is a separate condition that can stop engine capture. The local launcher handles ML readiness failure by warning and continuing deterministic IDS without feature streaming (`scripts/start-intriqo.sh:105–113`); earlier configuration validation may still reject missing artifact files.

## Control plane and agents

Event JSONB persists metadata; server does not independently recompute model score or validate a model registry signature. Event schema validates nonblank strings, severity and bounded details, but is weaker than a strict UUID/IP/timestamp/ML-receipt semantic validator (`schemas/events.py:19–52`). Treat authenticated sensor metadata as claimed evidence, not established truth.

ML anomalies do not auto-correlate or auto-dispatch (`correlation_service.py:79–80`, `event_service.py:96–119`). Dashboard analyst promotion links/creates incident and then Investigation. Existing investigation reads locked receipt without changing the detector decision (`agents/.../investigation/agent.py:1185–1223`). Generic details/evidence can carry future explanations/disagreement within byte limits, but typed normalization, prompts and UI would need explicit semantics; unknown fields are not automatically operationally consumed. Worker currently omits full feature vector, ports and original first/last timestamps from its event; inference time is the top-level timestamp, so delayed events may correlate poorly with packet-time rule events.

## Minimum package and integration constraints

Current loader only accepts the exact locked joblib, threshold JSON, feature_schema.json, model_metadata.json and contract hash, nine inputs, sklearn IsolationForest and fixed parameters. Configured alternate hashes are explicitly rejected (`inference_v2.py:222–225`). Replacing it with trained RF/XGB/LSTM therefore requires future versioned loader/worker adaptation; no truthful promise of zero code changes is possible. Preserve the architectural boundary: offline training produces immutable trusted artifacts; worker validates package, handles bounded inference and emits versioned evidence; engine remains deterministic and policy remains independent.

A future package should bind model versions/hashes, feature schema/order/dtypes/units, preprocessing fitted only on training, label vocabulary/order, calibrated probability semantics, supervised ensemble and independent anomaly contracts, temporal grouping/window/reset/masking specification, training provenance/split hashes, dependency lock, reproducible evaluation receipts and resource limits. Add artifact promotion/rollback and per-observation identity. These are requirements, not implemented features.
