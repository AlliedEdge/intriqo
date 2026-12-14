# C++ IDS and complete native feature contract

Audit date: 2026-12-14 (Asia/Kolkata). Commit: `c488c2979a9677c6d1159c4d176f756d86878bb8`. Initial tracked working tree: clean.

## Packet-to-event execution

`engine_main::run` → `LiveCaptureSource` / `PcapReplaySource` / `SyntheticCaptureSource` → `EngineImpl::receive_packet` → `IPv4Parser::parse` → `PipelineImpl::ingest` → `FlowTable::update` → `FlowFeatures::from_flow` → `DetectorRegistry::evaluate` → detector events → `EngineImpl::receive_event` → file/HTTP sink (optionally queued). Flow retirement separately invokes `FlowFeatureRecord[V2]::from_flow` and file sink submission. Sources: `engine/tools/engine_main.cpp:583–624`, `engine/src/runtime/engine_impl.cpp:220–329`, `engine/src/pipeline/pipeline_impl.cpp:32–129`.

Live capture configures libpcap snaplen/buffer/promiscuity/BPF/nonblocking dispatch and timestamp precision, polls a wake descriptor, publishes capture-drop metrics and idle callbacks (`engine/src/capture/live_source.cpp:88–285`). Classic PCAP parsing supports byte order and micro/nanosecond timestamps; normalises supported link types and retains file timestamps (`pcap_source.cpp`). PCAP replay configuration supports pacing, but normal CLI constructs `realtime=false` (`engine_main.cpp:587`). No PCAPNG reader is implemented. Capture normalisation handles Ethernet, raw IP, Linux cooked v1/v2, BSD loopback; accepting raw IPv6 link type does not implement IPv6 parsing (`capture_internal.hpp:139–201`).

Parser accepts IPv4 TCP/UDP/ICMP/OTHER, validates header/total/transport lengths, reads TCP flags and ports, sets ICMP/OTHER ports to zero. IPv4 total length is bytes including IP header, excluding link header. `payload_length` is IP payload, including transport header. No IPv6, VLAN decapsulation, checksum validation, TCP stream reassembly, fragment reassembly or fragment-offset rejection (`packet/parser.cpp:9–30`). This last omission is a concrete misparsing risk, not a demonstrated exploit.

## Flow semantics and concurrency

Key is `(src_ip,dst_ip,src_port,dst_port,protocol)`; reverse lookup joins bidirectional packets. First observed direction is forward, not guaranteed initiator/client/attacker. IDs are per-engine incrementing integers; exported identity pairs engine UUID and decimal-string flow ID. Default idle timeout 60 seconds, cap 100000 (`include/intriqo/flow/flow.hpp:78–103`). Hash table plus ordered idle index bounds storage and permits oldest eviction. FIN/RST counters do not trigger retirement; `FlowState::FINISHED` is not used by update. `first_seen` stays creation timestamp; `last_seen=max(last_seen,t)`; older packets add counters. V2 invalidates IAT on time reversal, dropping export rather than imputing (`flow_table.cpp:38–181`, `iat.cpp:7–38`).

Runtime/pipeline processing mutexes serialise mutations; detectors have their own mutexes; sink worker threads isolate I/O. This is not a verified parallel packet-processing architecture. Feature queue overflow drops records and increments counters without disabling deterministic IDS; event queue overflow/delivery failure stops capture (`runtime/engine_impl.cpp:177–236`; `transport/flow_feature_sink.cpp:232–262`; `queued_event_sink.cpp:214–245`). Regular-file writes can block; feature flush joins its writer and is not a strict shutdown-latency guarantee.

## Windows and detectors

Scan detector uses source-IP keyed fixed windows anchored to first admitted flow, default 10 s, 10 distinct destination ports and 10 flow attempts. Each FlowId counts once; one event per source window; ports aggregate across targets, while event destination is the triggering flow's destination. UDPScan is the same class with protocol UDP; TCP scan does not require SYN. State defaults: 4096 sources/100000 retained flow IDs. Watermark prevents time reversal reopening old windows (`port_scan_detector.cpp:41–147`, header:12–27).

SYN flood uses source/destination/destination-port fixed windows, unique initial-SYN FlowIds, directional SYN→SYN-ACK→ACK evidence, incomplete count and ratio. Defaults: window 10 s, attempts >=100, rate >=50/s, incomplete >=50 and ratio >=0.9, minimum elapsed 1 s, cooldown 10 s, state expiry 60 s, caps 4096 buckets/100000 identities (`syn_flood_detector.hpp:19–42`, `.cpp:138–399`). These are configurable rules, not validated statistical operating points. Registry freezes registration after evaluation starts, evaluates detectors sequentially and aggregates errors/statistics (`detector_registry.cpp:8–110`). There is no sliding feature-window sequence implementation; fixed detector windows must not be confused with flow aggregates.

## Feature conventions applying to every row below

All native flow counters are cumulative since flow creation, updated on each parsed packet; derived values are computed when a flow snapshot is extracted. Internally they are available during capture, but the external ML worker receives **only retired aggregates**, including eviction/shutdown partial lifetimes. “Completion” means engine retirement, not necessarily TCP close. No missing-value imputation: required fields absent/malformed are rejected; C++ counters start at zero and booleans false. Zero denominators produce zero. Numerical features must be finite/nonnegative. Counts are uint64 unless stated; flags uint32; rates/durations/fractions are double; booleans are JSON bool. UInt64/uint32 storage can wrap under extreme accumulation; no saturating-counter guarantee was found. First/last timestamps use system-clock capture time and serialize nine fractional digits in feature records.

Let N=Nf+Nr, B=Bf+Br, D=(last_seen-first_seen) seconds; B sums parsed IPv4 total lengths. These features do not contain labels, but using their final values for an earlier decision leaks future observations. Split by capture/session before deriving sequences or related samples. Metadata IDs/IPs/ports/export reason must remain provenance unless a justified deployment-valid feature experiment explicitly selects them.

| Exact native field | Type/unit/range | Definition/formula; direction | Default/missing | Source |
|---|---|---|---|---|
| packet_count | uint64 packets, 0..2^64−1 | N=sum 1, both | 0/reject missing | flow_table.cpp:110–112 |
| byte_count | uint64 bytes | B=sum IPv4 total_length, both | 0/reject | flow_table.cpp:112 |
| fwd_packet_count | uint64 packets | Nf=sum forward indicators | 0/reject | flow_table.cpp:138–140 |
| rev_packet_count | uint64 packets | Nr=sum reverse indicators | 0/reject | flow_table.cpp:141–143 |
| fwd_byte_count | uint64 bytes | Bf=sum forward IP lengths | 0/reject | flow_table.cpp:140 |
| rev_byte_count | uint64 bytes | Br=sum reverse IP lengths | 0/reject | flow_table.cpp:143 |
| duration_seconds | double seconds, >=0 | D; capture creation to maximum timestamp | 0/reject | flow_table.cpp:184–185 |
| bytes_per_packet | double bytes/packet, >=0; actual parsed mean <=65535 | B/N if N>0 else 0 | 0/reject | flow_table.cpp:188–189 |
| packets_per_second | double packets/s, >=0 | N/D if D>0 else 0 | 0/reject | flow_table.cpp:192–194 |
| bytes_per_second | double bytes/s, >=0 | B/D if D>0 else 0 | 0/reject | features/extractor.cpp:4 |
| syn_count | uint32 packets, <=N | packets with SYN bit, both directions | 0 (also non-TCP)/reject | flow_table.cpp:118 |
| fin_count | uint32 packets, <=N | packets with FIN bit | 0/reject | flow_table.cpp:125 |
| rst_count | uint32 packets, <=N | packets with RST bit | 0/reject | flow_table.cpp:126 |
| initial_syn_count | uint32 packets, <=syn_count | SYN=1, ACK/FIN/RST=0 (other bits permitted) | 0/reject | flow_table.cpp:119–120 |
| syn_ack_count | uint32 packets, <=syn_count | SYN+ACK=1, FIN/RST=0 | 0/reject | flow_table.cpp:121–122 |
| ack_count | uint32 packets, <=N | ACK=1, SYN/FIN/RST=0 | 0/reject | flow_table.cpp:123–124 |
| tcp_handshake_started | bool | first packet clean initial SYN, forward origin | false/reject | flow_table.cpp:64–66 |
| tcp_syn_ack_seen | bool | started AND reverse SYN+ACK without FIN/RST observed | false/reject | flow_table.cpp:127–130 |
| tcp_handshake_completed | bool | SYN-ACK seen then forward ACK without SYN/FIN/RST | false/reject | flow_table.cpp:132–135 |
| connection_attempts (internal only) | uint32 count | static_cast<uint32_t>(N), **not actual handshakes**; not serialized | 0 | features/extractor.cpp:4 |

Paths in the table beginning `flow_table.cpp` resolve to `engine/src/flow/flow_table.cpp`; other relative paths resolve under `engine/src/`. Handshake logic does not validate TCP sequence/acknowledgement numbers. Its booleans are observation evidence, not proof of an accepted connection.

## Frozen nine-dimensional v2 model order

V2 retains the 19 native serialized fields under `measurements`; adds `timing.policy`, `timing.gap_count`; and supplies exactly these model inputs (`ml/src/intriqo_ml/flow_features_v2.py:29–108`; `engine/src/features/flow_feature_record_v2.cpp:13–27`):

| Position/name | Type/unit/range | Formula and directionality | Availability/default/leakage |
|---|---|---|---|
| 1 duration_seconds | double s, >=0 | D, both | retirement; 0 if same-time; future leakage if used before retirement |
| 2 packet_count | uint64 packets | N, both | retirement; 0 initializer; projector rejects >2^53 |
| 3 packets_per_second | double packets/s | N/D else 0 | retirement; 0 at D=0 |
| 4 minor_direction_packet_fraction | double [0,0.5] | min(Nf,Nr)/N else 0; direction invariant | retirement; 0 at N=0 |
| 5 mean_ipv4_packet_bytes | double bytes/packet >=0 | B/N else 0; direction invariant | retirement; 0 at N=0 |
| 6 ipv4_direction_byte_imbalance | double [0,1] | abs(Bf−Br)/B else 0; direction invariant | retirement; 0 at B=0 |
| 7 syn_packet_fraction | double [0,1] | syn_count/N else 0; both | retirement; non-TCP 0 |
| 8 fin_packet_fraction | double [0,1] | fin_count/N else 0; both | retirement; non-TCP 0 |
| 9 flow_iat_std_seconds | double s, [0,D] | sqrt(sum((gap−mean_gap)^2)/K); K=N−1; population std over capture-order gaps | retirement; 0 for K<2; disabled/reversed/nonfinite timing rejects record |

IAT uses Welford updates over widened clock ticks (`engine/src/flow/iat.cpp:7–38`); not sample standard deviation and not directional IAT. Stored mean/M2/previous timestamp are internal state, not a packet sequence export. All nine fields are required; no nullable or learned imputation path. Python checks projections with rtol=1e−12, atol=1e−15. JSON parser limits 8192 bytes and 16 containers, rejects duplicate keys/nonfinite values and wrong schema. Inference projects float64-compatible values then casts to float32 `(1,9)`.

## Other exposed measurements

Parsed packet fields: timestamp, src/dst IPv4, src/dst port, protocol, total_length, payload_length, tcp_flags. These are internal packet observations, not all model inputs. Feature metadata: engine_instance_id, flow_id, first_seen, timestamp, export_reason, directional network tuple. Export reasons: idle_expired, capacity_evicted, shutdown_flush. `timing.gap_count=max(N−1,0)` is diagnostic.

Detector event statistics include unique_destination_ports, connection_attempts, observed window_seconds, threshold; SYN events also destination_port, initial_syn_attempts, syn_ack_count, completed/incomplete_handshakes, incomplete_ratio=I/A, rate_per_second=A/elapsed, and configured threshold/minimum/cooldown context. They belong to source/bucket windows, not a single flow vector (`engine/src/events/security_event.cpp:18–43`; `syn_flood_detector.cpp:188–219`). Runtime metrics include packet parsed/rejected/unsupported/truncated/drop/error counts, active/created/expired/evicted flows, detector state/rejections/errors, event queue/sink counters and feature generation/drop/timing counters (`engine/include/intriqo/metrics/metrics.hpp`). They measure health, not preselected network classification features.

## Compatibility and missing features

| Feature family | Status | Production compatibility |
|---|---|---|
| Native counts, durations, rates, flags, coarse handshake state | Implemented | Same parser/flow/extractor used for replay/live; lifecycle/capture differences remain |
| v2 direction fractions and IAT std | Implemented with explicit v2 measurement enabled | Causal at retirement; late timestamps invalidate timing |
| Directional rates, RST fraction, mean directional IP size | Calculable from exported counters | New versioned projection, not current frozen model |
| IAT mean/min/max/directional distribution | Partially calculable internally / missing export | Mean exists internally; broader statistics require changes |
| Packet length variance/min/max, TCP window, payload content/application features | Missing aggregate/export | Requires engine changes/new contract |
| DNS/HTTP/TLS semantic features, IPv6, TCP reassembly | Missing | Cannot be inferred from existing nine fields |
| CIC payload byte totals | Incompatible with IP total-byte meaning | Do not rename into native byte features |
| Dataset label, attack family, split/day/host identity shortcuts | Dataset-specific / leakage risk | Not legitimate label-free evidence of future attacks |
| Ordered packet/periodic flow sequence | Absent | LSTM cannot be trained by reshaping unrelated rows |

Retirement order is not a globally chronological observation sequence. Long-lived flows export late; capacity evictions and shutdown change segmentation. A causal sequence of *retired* observations could be designed in a future worker with explicit entity grouping, availability timestamps, late-event policy and bounded state; periodic active-flow LSTM would require a new observation export contract. Do not claim existing real-time/offline sequence equivalence.
