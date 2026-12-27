# February native dataset report

The source-qualified population comes from February chunks 1–26, a single continuous lab acquisition prefix. Chunk 27 was excluded for a truncated packet body. Phase 6A prepares features, labels and ordered histories for frozen evaluation. Its output contains no trained model scores. [Source qualification](FEBRUARY_SOURCE_QUALIFICATION.md)

## Annotation inputs

The original CSV and attack GT index uses the measured packet interval, with one second of allowance at either end. This selected 1,452,844 source rows. Invalid ports excluded 241 rows, leaving **1,153,535 explicit benign and 299,068 explicit attack rows**. All 159,571 intersecting GT rows indexed successfully. The source files that contributed rows were original CSVs 2, 3 and 4. These counts refer to indexed annotation records. Native support depends on the whole-flow matching and quarantine gates. The database is 435,929,088 bytes and took 38.53 seconds to prepare. [Annotation index receipt](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06a/annotation_index/index_report.json)

The native matcher requires an explicit original label and unique bidirectional tuple coverage. A positive needs covering same-family attack GT. A benign record is excluded if any same-tuple attack GT overlaps the interval. Unmatched traffic has unknown truth. GT and the flow CSVs may share the original labeling process. Family names follow the supplied UNSW source documentation. The strict family comparison uses the stored source spelling. The reporting label converts `Backdoor` to `Backdoors` after alignment.

## Native replay

The preparation adapter read **91,492,190 packets** and passed **91,491,050** to the engine. It excluded **1,086 IPv4 fragments** and **54 malformed IPv4 total lengths**, all recorded with original source position, timestamp, payload digest and available tuple metadata. The replay parsed **91,478,411** native packets and classified the other **12,639** as unsupported. v1 retired **1,017,113** flows, including **1,015,296** idle expirations and **1,817** terminal flushes. v1 receipts matched the native output exactly and all drop and sink error counters were zero.

The normalized 51,998,990,935-byte capture was prepared in 731.31 s at 45,084 KiB peak process RSS. Its SHA-256 is `94cddbea916f58f0daee761e95d81542d3b474fa48b4c583a479a491152bd408`. v1 replay and its audits took 341.79 s. The accepted v2 replay and its audits took 341.54 s. Both feature versions use the same source order, capture, original engine binary and flow retirement policy.

The first v2 engine pass finished cleanly, but the collector reached its inherited 10-second drain deadline with 6,803 receipts unpublished. The retry used a 180-second drain allowance, the same normalized capture digest and the same engine build. It retained the verified v1 result and produced a complete v2 receipt ledger. Both accepted runs recorded 1,017,113 exact receipts. Their peak queue depths were 1,759 and 1,161 respectively, with zero overflows. Receipt order is the sequence clock. Some lines were collected after engine exit, which is why this corpus supports order-only history. [Replay report](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06a/replay/stage_report.json) · [Collector recovery receipt](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06a/v2_recovery_receipt.json)

## Population and artifact gates

**LIMITED_EVALUATION_ONLY**. Exact v1/v2 comparison covered all **1,017,113** native rows and verified their common metadata and measurements. The eligible population contains **965,892** observations, including **913,965 benign** and **51,927 attack** targets. It is eligible for a one-time frozen within-lab evaluation of the intact prefix. The damaged final chunk limits inference to that prefix.

| Alignment status | Native rows |
|---|---:|
| AMBIGUOUS | 13,340 |
| EXACT | 968,132 |
| PARTIAL | 365 |
| UNKNOWN | 35,276 |

| Capture or alignment exclusion reason | Rows affected |
|---|---:|
| AMBIGUOUS | 13,340 |
| EXCLUDED_PACKET_PAIR_TIME_QUARANTINE | 409 |
| PARTIAL | 365 |
| SHUTDOWN_FLUSH_CENSORING | 1,817 |
| STAGE_EDGE_CENSORING | 1,902 |
| UNKNOWN | 35,276 |

Exclusion reasons can overlap. **51,221** distinct native observations were excluded. Unassigned labels were kept out of the evaluation. The row-level ledger separates the reason, class where assignable, and family. The source coverage below counts distinct original CSV rows represented by eligible native observations, so its unit differs from native target counts. [Native table receipt](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06a/native/dataset_report.json)

| Original source family | Valid index rows | CSV rows represented | Eligible native targets |
|---|---:|---:|---:|
| Benign | 1,153,535 | 913,965 | 913,965 |
| Analysis | 2,151 | 260 | 260 |
| Backdoor | 1,795 | 301 | 301 |
| DoS | 15,186 | 2,943 | 2,943 |
| Exploits | 39,116 | 19,448 | 19,448 |
| Fuzzers | 19,195 | 14,699 | 14,699 |
| Generic | 207,959 | 3,103 | 3,103 |
| Reconnaissance | 12,228 | 9,761 | 9,761 |
| Shellcode | 1,288 | 1,279 | 1,279 |
| Worms | 150 | 133 | 133 |

The median absolute native-to-source difference was 0.250 s at the start and 0.250 s at the end. The respective maxima were 0.700793 s and 0.960113 s. This is agreement within the source CSV's integer-second granularity. Separate retirement and source segmentation can produce different flow counts.

## Independence and sequence checks

The January comparison used 455,067 authorised training and selection targets. February eligible rows shared **0** annotation references and **0** timestamped observation fingerprints with that population. **304,202** eligible rows shared byte-exact float32 feature vectors and were retained. **3,634** shared an unscoped connection key. Acquisition and session identity and time ranges remain distinct. There were **427** native flows spanning at least one original chunk boundary and **487** flow/boundary crossings, consistent with a single engine state across the prefix.

L1 and L16 use the same **965,892** target IDs and receipt order. The L16 valid history length histogram is shown below. L16 had **145** cold starts. Exact sequence validation covered all **965,892** targets by comparing the online builder with an independent offline predecessor reconstruction. Masked positions use index -1 and gather no feature row. [Sequence and leakage audit](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06a/evaluation/evaluation_audit.json)

| L16 valid steps | Targets |
|---:|---:|
| 1 | 145 |
| 2 | 143 |
| 3 | 141 |
| 4 | 141 |
| 5 | 141 |
| 6 | 141 |
| 7 | 141 |
| 8 | 141 |
| 9 | 141 |
| 10 | 141 |
| 11 | 141 |
| 12 | 141 |
| 13 | 141 |
| 14 | 141 |
| 15 | 141 |
| 16 | 963,771 |

## Resources and frozen files

| Stage | Elapsed s | Peak process RSS KiB |
|---|---:|---:|
| PCAP preparation | 731.31 | 45,084 |
| Accepted v2 replay and receipt audit | 341.54 | 267,664 |
| Native table build and label alignment | 441.85 | 379,704 |
| Leakage audit and sequence materialization | 198.31 | 405,748 |

The freeze binds 59 artifact hashes and 6,317,641,081 retained bytes, including the preserved first v2 attempt. Feature, label and sequence windows are separate Parquet artifacts. Their SHA-256 fingerprints, the existing model and threshold receipts, source hashes and pre-access deviations are bound by the evaluation manifest. Fresh replays produce new engine UUIDs and receipt timestamps. The manifest identifies the exact published run. [Evaluation manifest](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06a/evaluation_manifest.json)
