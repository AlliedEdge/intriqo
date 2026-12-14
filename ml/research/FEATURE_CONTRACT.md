# Native research feature contract

Date: 2026-12-14. Proposed projection IDs: `intriqo.research.native.F0.v1` and `intriqo.research.native.F1.v1`. Preserve production `contracts/features/flow_features_v2.json`, its nine-input order, hashes and loader. Research projections consume validated v2 measurements without changing wire records. F1 superiority is an empirical question.

## Shared definitions, validation and availability

All inputs below become externally usable only on receipt of the retired record, as defined in [OBSERVATION_CONTRACT.md](OBSERVATION_CONTRACT.md). Internally computed packet aggregates do not imply earlier external availability. No final aggregate is valid for a pre-retirement prediction.

Let `N=Nf+Nr`, `B=Bf+Br`, `D=last_seen−first_seen` seconds, and `K=N−1` for nonempty flows. B sums parsed IPv4 total lengths including IP headers, excluding link headers; it is not application payload. Forward is first observed packet direction. Ratios use zero when their denominator is zero; that is a defined value, not missingness. Non-TCP TCP counters/booleans are zero/false. Actual exported flows are nonempty; reject N=0 research rows rather than fabricate traffic.

Reject missing required fields, nonfinite/negative numbers, inconsistent totals/projections, invalid booleans and impossible counter/handshake relationships. No default imputation. For selected count-valued inputs require integer value ≤2^53 for exact float64 representation; retain native integers for validation/derivation before conversion. Native counters are uint64, TCP counters uint32; extreme wraparound is not guaranteed detectable, so flag suspicious consistency failures. Model tensors are float32 after explicitly versioned training-only transforms; check finite representability and document rounding. No arbitrary clipping based on test quantiles.

Sources used below:

- S1: `engine/src/flow/flow_table.cpp::FlowTable::update`, duration/rate updates; `engine/include/intriqo/flow/flow.hpp` storage.
- S2: `engine/src/features/flow_feature_record.cpp::from_flow/to_json`; `engine/src/features/extractor.cpp` native extraction.
- S3: `engine/src/features/flow_feature_record_v2.cpp::project/from_flow/to_json`; `engine/src/flow/iat.cpp` Welford population IAT.
- S4: `ml/src/intriqo_ml/flow_features_v2.py` validation/projection; `contracts/features/flow_features_v2.json` production definition.

## F0: frozen native baseline

Exact vector order below. All rows use receipt-time availability and reject-missing policy above. Real-valued features are JSON numbers / double; N is a native uint64 projected as a numeric scalar.

| # / feature | Definition | Unit; valid range / type | Source |
|---|---|---|---|
| 1 duration_seconds | D | seconds; finite ≥0, real | S1/S3/S4 |
| 2 packet_count | N | packets; integer 1..2^53 for research model conversion | S1/S3/S4 |
| 3 packets_per_second | N/D if D>0 else 0 | packets/s; finite ≥0, real | S1/S3/S4 |
| 4 minor_direction_packet_fraction | min(Nf,Nr)/N | fraction; [0,0.5], real | S3/S4 |
| 5 mean_ipv4_packet_bytes | B/N | bytes/packet; [0,65535], real; positive for valid nonempty parsed IPv4 | S1/S3/S4 |
| 6 ipv4_direction_byte_imbalance | abs(Bf−Br)/B | fraction; [0,1], real | S3/S4 |
| 7 syn_packet_fraction | syn_count/N | fraction; [0,1], real | S1/S3/S4 |
| 8 fin_packet_fraction | fin_count/N | fraction; [0,1], real | S1/S3/S4 |
| 9 flow_iat_std_seconds | sqrt(M2/K), population std of nondecreasing capture-order gaps; 0 if K<2 | seconds; [0,D], real | S3/S4 |

V2 rejects disabled/reversed/nonfinite timing rather than imputing it. K is verified against timing.gap_count. IAT is neither directional nor sample standard deviation. All nine are existing native inputs; F0 research identity does not relax production acceptance rules.

## F1: extended projection from existing measurements only

F1 is F0 in its exact order followed by the eleven rows below, for 20 scalar inputs. All use receipt-time availability and reject-missing policy. No new engine measurements, addresses, protocol encoding or ports are added. These extensions are candidates, not an asserted optimal feature selection.

| Append order / feature | Definition | Unit; valid range / type | Existing source |
|---|---|---|---|
| 10 byte_count | B | bytes; integer 0..2^53, additionally consistent with parsed counts/length bounds | S1/S2 measurements.byte_count |
| 11 bytes_per_second | B/D if D>0 else 0 | bytes/s; finite ≥0, real | S2 measurements.bytes_per_second; recompute consistency |
| 12 min_direction_mean_ipv4_bytes | min(Bf/Nf if Nf>0 else 0, Br/Nr if Nr>0 else 0) | bytes/packet; [0,65535], real | S1/S2 directional counts/bytes; derived |
| 13 max_direction_mean_ipv4_bytes | max of the same two directional means | bytes/packet; [0,65535], real | S1/S2; derived |
| 14 rst_packet_fraction | rst_count/N | fraction; [0,1], real | S1/S2 measurements.rst_count; derived |
| 15 initial_syn_packet_fraction | initial_syn_count/N; SYN with ACK/FIN/RST clear | fraction; [0,1], real | S1/S2 measurements.initial_syn_count; derived |
| 16 syn_ack_packet_fraction | syn_ack_count/N; SYN+ACK with FIN/RST clear | fraction; [0,1], real | S1/S2 measurements.syn_ack_count; derived |
| 17 ack_only_packet_fraction | ack_count/N; ACK with SYN/FIN/RST clear, other bits allowed | fraction; [0,1], real | S1/S2 measurements.ack_count; derived |
| 18 tcp_handshake_started | First packet is qualifying initial SYN | bool encoded 0/1; unitless | S1/S2 same-named measurement |
| 19 tcp_syn_ack_seen | Started, then qualifying reverse SYN+ACK observed | bool encoded 0/1; unitless | S1/S2 same-named measurement |
| 20 tcp_handshake_completed | SYN+ACK seen, then qualifying forward ACK observed | bool encoded 0/1; unitless | S1/S2 same-named measurement |

Directional means are sorted to avoid requiring an initiator convention. An absent direction yields zero by definition. Handshake booleans retain the engine's first-observed-direction semantics; they do not verify TCP sequence numbers or prove successful application connection. Validate completed ⇒ syn_ack_seen ⇒ started. F1 includes algebraic redundancy (e.g. B can be inferred from F0 N and mean); quantify redundancy/inductive-bias effects with ablations instead of attributing all gains to new information.

## Exhaustive disposition of other exported measurements

| Measurements / information | Category and decision |
|---|---|
| duration_seconds, packet_count, packets_per_second | Existing F0; no duplicate columns |
| byte_count, bytes_per_second | Existing native measurements selected directly in F1 |
| bytes_per_packet | Existing measurement; exactly F0 mean_ipv4_packet_bytes, so excluded duplicate |
| fwd_packet_count, rev_packet_count | Existing native measurements; use in F0 fraction and F1 directional means, not selected raw to avoid first-direction bias and redundant totals |
| fwd_byte_count, rev_byte_count | Existing native measurements; use in F0 imbalance and F1 directional means, not selected raw |
| syn_count, fin_count | Existing native measurements already used as F0 fractions; no duplicate raw counts |
| rst_count, initial_syn_count, syn_ack_count, ack_count | Existing measurements used in new F1 fractions; no duplicate raw counts |
| Three exported handshake booleans | Existing native measurements selected in F1; coarse evidence only |
| timing.gap_count | Alignment/quality diagnostic; derivable from N; not an additional predictor |
| Directional rates, min/max directional packet counts, count imbalance | Derivable without engine changes; not selected in initial F1 because redundant with selected aggregates; separately version any later ablation |
| Mean IAT | D/K when K>0 (else 0), only under valid v2 nondecreasing capture-order timing; telescoping gaps justify derivation. Candidate derivable, not selected initially |
| engine UUID, flow ID, first/last packet time, receipt/ordinal, capture/parent/session/hash, record position | Metadata for alignment, grouping, chronology and provenance only; never numeric/encoded model inputs |
| Raw IPs, ports, protocol, export_reason | Network/lifecycle metadata only in F0/F1. IPs identify groups; ports and protocol can encode lab scenarios; export_reason depends on operational policy. Reason/protocol are useful stratified diagnostics |
| Dataset name, day/date, split, attack schedule, family/labels, annotation confidence, heuristic attack names | Excluded from classifier inputs: target/provenance or leakage shortcuts; schedules may justify labels only with independently verified matching |
| Detector-window unique ports, attempts, incomplete ratio, detector thresholds / event severity | Different observation unit, unavailable as aligned retired-flow measurements; exclude from F1 and never join rule conclusions as ground truth |
| Runtime capture/drop/queue counters | Health/coverage diagnostics, not predictors; deployment-specific load could leak scenario/split |

This accounts for all 19 serialized native measurements, timing diagnostics and exported metadata described in `docs/ml_audit/02_CPP_IDS_AND_FEATURE_CONTRACT.md`.

## Future engine-dependent features and incompatible sources

Packet length variance/min/max, IAT min/max/directional distributions, TCP window summaries, payload/application/DNS/HTTP/TLS aggregates, IPv6/reassembly support and periodic active-flow snapshots require new engine aggregation/parsing/export contracts. Internal connection_attempts is merely a truncated packet count, not a serialized handshake count. Individual packet payload_length/tcp_flags and internal IAT state do not constitute existing retired-record inputs.

Public CIC payload length columns cannot become IPv4 total-byte features by renaming; original flag/IAT columns lack demonstrated semantic parity. Current CIC adapter provides only duration/count/rate under its legacy projection, not F0 or F1. Never fill the other six F0 features with guessed zeros or manufacture native records from those CSVs.

Train-only log transforms/scaling may be compared under explicit preprocessing versions. Keep feature order, units, source equations, validation policy, fitted transforms and numerical dtype in every future artifact manifest. F0/F1 comparisons must use the same eligible target cohort, splits, labels and tuning budget, and publish exclusion coverage for each projection.
