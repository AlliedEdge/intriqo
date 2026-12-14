# Datasets, compatibility and leakage

Audit date: 2026-12-14. Source commit: `c488c2979a9677c6d1159c4d176f756d86878bb8`. Static inspection; historical results are not current test execution.

## Inventory and evidence strength

| Dataset | Local evidence and status | Inputs/labels/identity | Provenance/licensing limitation |
|---|---|---|---|
| CICIDS2017 MachineLearningCSV-derived Parquet | Eight external parquet files present under `/run/media/rayan/Workspace/08_Datasets/cicids2017/machine_learning/`; repository has config, preparation code, historical receipts/model results | Recorded 79 columns incl Label; native-compatible projection only duration/count/rate. This subset lacks flow IDs/IPs/timestamps according to recorded audit | Official UNB URL is configured, but conversion chain/current full data integrity not independently reconstructed; no dataset licence grant inferred from repository code licence |
| Corrected CICIDS2017 | Referenced in dataset discussion; no corrected corpus/adapter/checkpoint located | No verified local schema/class counts | Absent from inspected dataset locations |
| CSE-CIC-IDS2018 | Metadata-only verification JSON, status BLOCKED_ON_LABEL_ALIGNMENT; receipt says no object bodies downloaded | Schedules/PCAP/log candidate, not enrolled rows | Historical source/licence claims only; no current remote verification |
| UNSW-NB15 | Discussed candidate, no implemented adapter or local corpus found | Not verifiable | Not present in inspected repository/data locations |
| NF-UQ-NIDS family | Discussed candidate, no implemented adapter or local corpus found | NetFlow fields cannot automatically substitute for native packet semantics | Not present in inspected repository/data locations |
| IoT-23 | Verification receipt records one bounded scenario acquisition and later integrity/alignment block | Zeek-derived analyst labels; no qualified native training corpus | Receipt records CC BY 4.0 and official-linked source; current external files not independently established |
| Controlled v2 custom traffic | Local enrolled manifests, 26 native feature rows, label metadata, replay reports; 12 capture identities | 6 train BENIGN; validation/test each 1 BENIGN +9 ATTACK. Native first/last times, tuple, capture/group/scenario/label IDs | Controller-generated lab ground truth; not public production traffic; raw capture chain not fully rehashed by this audit |
| Prototype/fixture traffic | C++/Python fixture builders and small prototype exports present | Synthetic feature/packet data | Engineering correctness tests, not independent research population |

Top-level datasets/pcaps directories do not contain public traffic corpora. Local ML artifacts are ignored/untracked (`git ls-files ml/artifacts` returned no entries). Report 09 lists artifact paths. Never equate a filename containing `.pcap_ISCX.csv.parquet` with raw packets.

External parquet observed byte sizes: Monday 57011041; Tuesday 45553171; Wednesday 67414946; Thursday afternoon 24090104; Thursday morning 17249369; Friday DDoS 22188516; Friday PortScan 15688379; Friday morning 19352181. File presence/size verified; row contents were not reopened. Historical reconstruction receipt `ml/artifacts/feature-analysis/v2/cicids2017_reconstruction_status.json` supplies further footer/hashing observations, not new audit measurements.

## Preparation and partitioning

`datasets/config.py:19–35,95–150` fixes feature vocabulary, source and capture-day assignments; forbids a day crossing splits. Dev config assigns Monday train_normal, Tuesday validation, Wednesday test. Target proportions are descriptive; this is not a random 60/20/20 row split. Labels remain metadata, no shuffling/SMOTE/oversampling. Missing/nonfinite/negative/impossible counts/durations/rates are rejected (`datasets/mapping.py:87–177`). Zero-duration rows are rejected by CIC mapping, while native zero-duration flows are legal with zero rate: a distribution mismatch.

Duplicate policy is exact complete row within source file; fingerprint includes path and label (`prepare.py:255–258`). It does not globally remove label-agnostic duplicates across files/splits. It may remove real repeated flows when source identity is absent and change class distributions. Preparation makes two passes, records rejections/provenance/quality and checks consistency; optional standardisation fits train only (`:410–426,461–569`). Test statistics may be exported (`cicids2017-dev.json include_test_statistics=true`); keep exploratory inspection separate from sealed evaluation.

Saved baseline metadata records train 502635 BENIGN; validation 412460 BENIGN/5931 FTP-Patator/3219 SSH-Patator. Saved test receipt reports 416715 BENIGN and 193756 attacks. Documentation breaks attacks into Hulk 172846, GoldenEye 10286, slowloris 5385, Slowhttptest 5228, Heartbleed 11; these totals are historical report values, not recomputed raw-source counts. No known local class distributions are assigned to absent datasets.

## Feature compatibility matrix

| Candidate source feature | Native target | Status/reason |
|---|---|---|
| CIC Flow Duration µs | duration_seconds | Mapped / 1e6, but timeout/session semantics still differ |
| Total Fwd + Backward Packets | packet_count | Mapped aggregate, direction invariant; extractor retention differs |
| Flow Packets/s | packets_per_second | Mapped only finite/nonnegative and consistent with N/D |
| CIC payload length totals/means | native byte_count/mean_ipv4_packet_bytes | Incompatible units/meaning: IPv4 total length includes IP headers |
| CIC original SYN/FIN/RST counts | native flags/fractions | Excluded in code; historical extractor defects and semantics need verification |
| CIC backward packet fraction | minor_direction_packet_fraction | Algebra possible but not implemented in current CIC adapter; direction/flow lifecycle audit required |
| CIC Flow IAT Std | flow_iat_std_seconds | Not safely mapped without proving population/sample divisor, ordering, units and retirement semantics |
| NetFlow bytes/packets/time | native counts/rates | Candidate only; exporter sampling, direction, length and timeout semantics not verified |
| Raw qualified IPv4 PCAP | all native v2 fields | Strongest implementation parity: replay same C++ path; capture loss, clock and segmentation still need qualification |
| Label/attack schedule/day/flow ID | target/provenance | Exclude from model inputs; partition and alignment evidence only |

## Native replay and label integrity

`native_v2_eval/replay.py:55` invokes engine replay and checks shutdown/counters. `alignment.align_record:87–213` matches experiment ID + directional tuple + interval; only exact tuple and exactly equal first/last timestamps are eligible. Multiple overlaps become AMBIGUOUS, no candidate UNKNOWN, partial overlap PARTIAL; never silently label unmatched as benign. Strict equality improves conservatism but can select artificial easily aligned flows and reject real traffic, causing selection bias. Directional matching can reject reverse-first captures.

`native_v2_eval/splits.py:36–111` checks capture group, parent capture, PCAP hash, source-label identity and duplicate native row identity across splits. Repeated feature vectors are intentionally reported as representation collisions, not automatically disallowed. Capture separation alone does not enforce temporal train-before-validation-before-test order or independence of shared lab generators/hosts. V2 verifier is experiment-specific (26/12/6/10/10), not a general dataset registry.

Labelled replay can become reliable if raw bytes and extraction settings are immutable, labels are independently justified, clocks and first-observed direction are understood, ambiguous/unlabelled coverage is quantified, capture losses are reported, and all splits are assigned at capture/session level before feature/sequence selection. Full-flow vectors cannot be used as early-warning inputs. Replaying until EOF produces shutdown_flush aggregates where live execution may wait another 60 s or indefinitely; evaluate observation-availability time, not just packet last_seen.

## Scientific risks

Small lab sample, one benign validation/test flow, common generator/topology, target-label selection, feature collisions, class-dependent duplicate removal, unverified capture-ground-truth reconstruction, and misleading test-access receipt wording constrain claims. No public cross-dataset trained evaluation exists in the inspected implementation. Row-order reshaping into LSTM would invent chronology. A class label or score must never become policy authority. Existing artifact reports describe historical external source availability; they do not authorise downloads or establish current licensing.
