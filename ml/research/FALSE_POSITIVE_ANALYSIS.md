# Primary ensemble false-positive analysis

A produced 24,167 false positives at its frozen 0.1% development operating point. February's 913,965 benign observations would allow 913 false positives at the stated cap, so the frozen decision rule produced 23,254 above that count. These are native flow observations. A single traffic behavior can yield multiple receipts, and alerts can cluster around the same endpoint pair or exact feature vector. [Verified operating points](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06b/checked_metrics/operating_points.csv)

## Chronology and traffic strata

The pre-specified analysis groups observations into half-open one-hour UTC blocks based on the first packet within the capture. It retains partial edge hours and missing hours within each acquisition span. These are capture-time exposure bins. Histories use native receipt order, and the block time does not measure prediction availability. The February block table carries support, TP, FP, FN, TN, and both rates for the eleven original 0.1% operating points. Rates are undefined when their denominators are zero. [Analysis design](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06c/design.json) · [Hourly outcomes](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06c/audit/frozen_utc_hours.csv) · [Hourly figure](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06c/figures/february_utc_hours.pdf)

Endpoint groups use the unordered IP pair inside the acquisition and engine instance. Connection rows use the bare bidirectional IP, port and protocol tuple. Source groups use the first listed source or GT reference as a deterministic grouping key. Source-candidate cardinality and reuse flags separately capture ambiguity and repetition across all listed references. CSV files represent partitions of the evidence from the same laboratory acquisition. [Endpoint pairs](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06c/audit/endpoint_pairs.csv) · [Connection groups](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06c/audit/tuple_group_groups.parquet) · [Source groups](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06c/audit/source_groups.parquet) · [GT groups](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06c/audit/gt_groups.parquet)

The group tables retain benign exposure alongside FP counts, plus attacks and recall where supported. Their strata cover protocol, packet-count bins, direction, handshake completion, retirement reason, L16 length, repeated vectors, repeated tuples, source file, source agreement evidence and each constituent's frozen 0.1% decision. The three-bit pattern uses RF, XGBoost and L16 in that order. The ensemble decision is based on its original mean score and its own frozen boundary. The bit patterns measure constituent agreement at their respective original boundaries. [Strata](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06c/audit/strata.csv) · [Protocol and size](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06c/audit/protocol_packet_bins.csv) · [Endpoint and attack family](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06c/audit/endpoint_families.csv) · [Source file and family](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06c/audit/source_file_families.csv)

## Source-evidence review

Case selection takes the earliest receipt from each of the three endpoint groups with the most FPs and from each nonempty FP packet-count bin, deduplicates these selections, and takes the earliest FN from each missed family. The independent case query reads the sealed native provenance and the read-only source annotation index. It checks the canonical tuple, overlapping and covering intervals with the frozen one-second tolerance, unique covering source, matched candidate counts, and GT support or conflicts as appropriate. The JSON identifies exact rows and includes score values, orientation, packet count, L16 valid length and retirement reason. These checks measure consistency with the available laboratory evidence. All source labels are retained. [Case evidence](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06c/audit/source_cases.json) · [Native alignment rules](../src/intriqo_ml/research/unsw_alignment.py)

## Measured concentration


- **Hours.** All 13 February hours contained false positives. A's hourly FPR ranged from 1.96% to 3.28% with 14,887 to 83,770 benign observations per hour. Recall ranged from 99.95% to 100%. RF ranged from 1.93% to 3.59% FPR and 99.29% to 99.88% recall. The partial hours are included in these ranges.
- **Endpoints and connections.** FPs occurred in 74 of 145 pairs. The top three accounted for 3,453 FPs (14.3%) and the top ten for 10,276 (42.5%), on just 11,397 benign observations (1.25% of benign exposure). The three largest FP pairs had FPRs of 88.2%, 95.6% and 94.9%, with attack misses of 1, 0 and 1. Across pairs with at least 100 benign rows, FPR ranged from 0 to 100%. The connection and first source-reference grouping tables have at most one eligible observation per key. Concentration emerges at the broader endpoint and vector levels. Within the FP cohort, 4,420 observations share their exact vector with at least one other FP and the ten most common vectors account for 2,195 FPs.
- **Flow sizes.** Flows of 10–99 packets contributed 18,012 FPs (74.5% of all FPs) on 454,275 benign observations (3.97% FPR). Two-packet flows contributed 5,550 on 7,129 (77.85% FPR), and 100-plus-packet flows contributed 256 on 202,131 (0.127% FPR). The one-packet bin contained six benign observations, all flagged.
- **History.** Cold starts had 37 FPs in 138 benign observations (26.81% FPR). Full length had 24,006 in 912,310 (2.63% FPR). Cold starts have high observed risk in a small stratum and explain few of the total. All ten misses had full histories.
- **Constituent decisions.** All three constituent models individually flagged 21,237 of A's FPs (87.9%) at their own original operating points. Two flagged another 2,838, one flagged 91, and zero flagged one. Seven FN observations had no constituent alert and three had one constituent alert. Broad agreement among constituents is compatible with a shared shift in score tails.
- **Source confidence.** Each FP has a single listed source candidate. The 16 benign observations with two candidates and a unique covering source include zero FPs. A's FPR by source CSV was 2.68%, 2.69% and 2.54% for files 2, 3 and 4. The corresponding attack misses were 2, 5 and 3. By family the ten misses were 2 DoS, 4 Exploits, 1 Fuzzer and 3 Generic. These groupings support the existing alignment semantics and describe source-level variation.

[Concentration figure](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06c/figures/fp_concentration.pdf) · [Full stratified counts](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06c/audit/strata.csv)


## Reviewed examples

All 8 FP and 4 FN cases passed the source recheck. The FP cases had covering benign source rows and zero overlapping attack GT candidates. Each FN case had a covering attack source row and corroborating attack GT. The cases include early flow histories and mature histories with differing packet sizes. The table shows two of the FP cases and the first miss in every missed family.

| Result | Saved row | Family | Covering source | GT | Packets | L16 valid | A score |
| --- | ---: | --- | --- | --- | ---: | ---: | ---: |
| FP | 90 | Benign | UNSW-NB15_2.csv:387458 | None | 18 | 1 | 0.996739 |
| FP | 76 | Benign | UNSW-NB15_2.csv:387419 | None | 2 | 1 | 0.998675 |
| FN | 21,164 | DoS | UNSW-NB15_2.csv:409595 | NUSW-NB15_GT.csv:16667 | 4 | 16 | 0.353849 |
| FN | 93,173 | Fuzzers | UNSW-NB15_2.csv:512814 | NUSW-NB15_GT.csv:35243 | 2 | 16 | 0.334896 |
| FN | 306,886 | Exploits | UNSW-NB15_3.csv:142874 | NUSW-NB15_GT.csv:68465 | 8 | 16 | 0.00663302 |
| FN | 472,552 | Generic | UNSW-NB15_3.csv:391652 | NUSW-NB15_GT.csv:95786 | 8 | 16 | 0.0066054 |

[Full case records](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06c/audit/source_cases.json)
