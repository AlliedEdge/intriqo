# Phase 5A causal replay contract

Research driver: `research/tools/temporal_replay.cpp`, linked against the existing engine static library. Production source, runtime defaults and feature serialization are unchanged. It exposes the existing `PcapReplayConfig.realtime` capability and preserves one pipeline across ordered input chunks. A global steady-clock anchor prevents pacing from restarting at chunk boundaries. A wrapping feature sink records enqueue decisions separately from the unchanged asynchronous file sink and live receipt collector.

## Clock meanings

- Packet event time is the original PCAP timestamp, converted exactly to native nanoseconds. Packet delivery follows capture order, including reversed timestamps.
- Flow first/last times are flow-table packet aggregates. Neither is a retirement or receipt clock.
- `FlowTable::update` expires flows using the incoming packet timestamp. `PipelineImpl::maintain` can expire state without packets; PCAP replay does not install live idle maintenance callbacks. There is no continuously advancing PCAP watermark during packet silence.
- Retirement occurs synchronously during ingest/maintenance, capacity eviction or terminal flush. Feature construction and sink submission follow retirement. FIN/RST alone do not retire flows.
- The research logical clock is the maximum event timestamp delivered so far, paired with a strictly increasing enqueue ordinal and triggering packet ordinal. It is a simulated zero-transport-delay decision clock for this packet-driven driver, not historical sensor availability. It is never computed as last packet plus timeout. Terminal flush retains the last logical clock and is explicitly distinguished by export reason.
- Asynchronous queue acceptance is not delivery. The existing collector records actual UTC, monotonic receipt time and ingest ordinal when each complete line becomes visible. Queue counters and exact record hashes audit losses/order. Physical and logical clocks remain separate.
- Prediction availability would follow validated receipt and inference admission/completion. Phase 5A makes no measured production prediction-delay claim. LSTM smoke timing is engineering compute time only.

## Evidence and scope

Final evidence is under `phase_05a/replay_v3/`. The five-packet nanosecond fixture includes a reversed timestamp, a flow crossing a chunk boundary, idle retirement, and shutdown flush. Joined/split and paced/virtual runs have byte-identical feature streams, original packet timestamp ledgers and logical enqueue ledgers. All runs retain one late packet, three idle retirements and one flush. Exact collector receipts have zero losses/overflows.

The bounded January excerpt skips the first 1,000 packets in chunk 1, then retains 227 complete packets spanning 1.999407 seconds, bounded by two capture seconds and 20,000 packets. Its paced/virtual outputs match exactly: 37 terminal observations, no idle retirements, no late packets and no queue loss. This excerpt verifies feature/receipt parity but does not establish real-data idle-retirement equivalence; that behavior is covered by the synthetic fixture. It is not a load or queue-saturation qualification.

Initial experiments remain preserved. The first multi-chunk paced run exposed a local pacing reset; the global-anchor correction is covered by final `replay_v3`. The first real excerpt contained only two sparse packets, so the final bounded excerpt starts later. Exact measured durations, CPU seconds, cumulative child-process peak RSS and all counters are in `replay_v3/replay_results.json`.

**Readiness: limited pass for the explicitly defined packet-driven research clock on tested fixtures.** Equivalence to live idle maintenance, physical prediction latency, or full-acquisition age-bounded context is not established. Existing January observations have not been assigned retrospective logical timestamps. Sequence feasibility therefore uses their verified receipt order only, with no context-age calculation.

| Run | Wall seconds | Child CPU seconds | Cumulative child peak RSS KiB |
|---|---:|---:|---:|
| fixture_paced | 3.2316 | 0.0239 | 34484 |
| fixture_virtual | 0.0277 | 0.0238 | 34780 |
| chunks_paced | 3.2290 | 0.0219 | 34780 |
| chunks_virtual | 0.0203 | 0.0151 | 34908 |
| january_paced | 2.0220 | 0.0238 | 34908 |
| january_virtual | 0.0265 | 0.0214 | 35036 |
