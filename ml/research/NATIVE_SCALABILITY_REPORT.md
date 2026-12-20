# Phase 4B native scalability and source gate

**Decision:** Stage A and B continuous January parent streams passed. Stage C was stopped before extraction because three nominally different January chunks are byte-identical and the frozen numeric capture order reverses twice. This is a source admission blocker, not an engine scalability failure.

The [frozen plan](manifests/phase_04b_january_plan.json) fixed Stage A as chunks 1–2, Stage B as 1–5 and Stage C as 1–53, with numerical order, a single engine state, source-size verification, parser accounting and a 100 GiB/8 GiB free disk/available RAM gate. The research-only [parent-stream adapter](../src/intriqo_ml/research/unsw_parent_stream.py) verifies source sizes and SHA-256, streams packets from classic PCAP or PCAPNG into a temporary nanosecond classic PCAP, and runs the native engine without resetting state between chunks. All admitted packet payload bytes, timestamps and ordering are preserved; only the container and timestamp representation change. It logs each excluded packet with source path, ordinal, timestamp, category and raw SHA-256, then deletes the temporary combined capture after receipt and flow checks. Failure leaves a `.failed` evidence directory and removes the large temporary capture. A file checkpoint is never presented as an engine-state checkpoint.

| Stage | Source packets | Excluded | Engine seen | Parsed / unsupported | Flows written v1 / v2 | Outcome |
|---|---:|---:|---:|---:|---:|---|
| A, 2 chunks | 3,415,660 | 18 fragments + 3 malformed | 3,415,639 | 3,415,197 / 442 | 39,758 / 39,758 | Passed |
| B, 5 chunks | 8,654,463 | 28 fragments + 3 malformed | 8,654,432 | 8,653,308 / 1,124 | 96,727 / 96,727 | Passed |

All v1/v2 replays had zero engine malformed packets after the adapter, feature drops, queue overflows, write failures and receipt mismatches. Stage B peak feature queues were 2,427 (v1) and 1,063 (v2), below the 65,536 cap. The [Stage B continuity audit](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_04b/stage_b_continuity_audit.json) counts 13, 10, 18 and 21 flows spanning the four successive file boundaries. The recent 100,000-packet exact fingerprint window found zero duplicate candidates in Stage B; this is a bounded packet check, not a global uniqueness claim.

The [offline diagnostic](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_04b/chunk01_packet_diagnostic.json) resolved the Phase 4A unexplained rejection: chunk 1 had four fragments plus one IPv4 total-length-over-capture packet; chunk 2 had 14 fragments plus two such length failures. All 18 pilot fragments would have been rejected by the native parser. Across Stage B, six of 28 fragments would have been accepted by the native parser without the adapter, so the adapter excludes every fragment and quarantines matching native observations by protocol, unordered IP pair and ±60 seconds. Twenty timestamp reversals within the five source chunks were recorded, with original packet order retained. No production parser was changed.

The [bounded Stage C preflight](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_04b/stage_c_preflight.json) checked source sizes and the first 20,000 packets of each of 53 chunks. Eleven have classic PCAP magic and 42 PCAPNG; the sample datalink and timestamp resolution were compatible. It then SHA-256-hashed same-size candidates and proved chunks **21, 32 and 52** are the same 1,028,743,892-byte file (`454e6e842eb463ab9548f607aabc22398f6f3146b78bb54074693869ad908e1f`). Sample starts reverse at 31→32 and 51→52. Chunk 51 also starts after the frozen January 22 UTC annotation window. These hard gates failed before a complete 53-file structural scan; no full-January replay was launched. No February PCAP was accessed.

Before the gate, 53 source files totalled 53,861,864,270 bytes; measured free disk was 270,585,757,696 bytes and available RAM 12,843,913,216 bytes. Stage B took 132.07 s wall with 88,264 KiB peak measured process RSS and left 311 MiB of replay evidence; the January index took 14.28 s/190,980 KiB. A simple Stage B size-rate projection for a 53.86 GB source is roughly 24 minutes and 54 GB of temporary capture plus several GB of output; this is a planning estimate, not measured Stage C performance. Stage A took 52 s and left 128 MiB. The [Stage A](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_04b/stage_a_path_erratum.json) and [Stage B](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_04b/stage_b_path_erratum.json) path errata correct stale `.partial` paths in the original metadata; numerical counters are unchanged.

Reproduce from `ml/` with the Phase 3A research Python environment:

```bash
PYTHONPATH=src /run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03a/env/bin/python -m intriqo_ml.research.unsw_parent_stream --stage A --with-v2 --output /path/to/new-stage-a
PYTHONPATH=src /run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03a/env/bin/python -m intriqo_ml.research.unsw_parent_stream --stage B --with-v2 --output /path/to/new-stage-b
PYTHONPATH=src /run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03a/env/bin/python -m intriqo_ml.research.unsw_stage_c_preflight --output /path/to/new-preflight.json
```

Original capture files and production components were not modified. Source correction and a revised, predeclared capture-order and partition plan are required before Stage C can be reconsidered.
