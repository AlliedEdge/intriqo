# Phase 2B native extraction report

Date: 2026-12-16. Scope was frozen in [the pilot manifest](manifests/phase_02b_pilot_manifest.json) before Phase 2B label inspection or extraction. Both complete captures are development material from the provisional shared GeNIS v1.0.0 CyberRange parent. UNSW remains untouched. The original packet files and source ZIP were not changed.

## Source and conversion

The complete `1-packets.zip` MD5 is `5afbceaadfe3c3476f54723434d59b4a`, matching the [Zenodo v1.0.0 published digest](https://zenodo.org/records/14919237). Each selected extracted PCAPNG was compared byte for byte with its ZIP member. The GT CSV SHA256 is `2c45c27bd84c98788a91f3909e653a7f1e949f894a4806f7324e1c0432acb19e`. [Source verification receipt](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_02b/selected_source_verification.json).

| Complete capture | Source bytes / SHA256 | Packets | Global reversals | Conversion |
|---|---:|---:|---:|---|
| `benign-admin-activity.pcapng` | 1,514,016 / `98eed6135bdb835d5a9926abe0af648f8613577328d21edd5e459b247fc0e6ee` | 8,908 | 0 | Exact packet parity |
| `attack-bruteforce-smb.pcapng` | 16,418,576 / `3895bd463bce4863642ed53924c66c53c7f475bebe042b0356fb21924847fc6c` | 112,746 | 24 | Exact packet parity |

`capture_conversion.py` uses installed Wireshark `editcap 4.6.4 -F nsecpcap` on each single-interface Ethernet capture. It checks every converted packet against the source in order: nanosecond timestamp, captured/original lengths, datalink and bytes. Both capture and converted streams have a `1/1,000,000,000` second clock. The two packet-record digests match source to output. Mixed interfaces, datalinks and incompatible clocks fail before conversion. Converted PCAP SHA256: benign `7e9c2f3d4bf73697271aa6b9d86b7c2bc13acdb25082def5871ec704a631f6e3`; SMB `9cb785e74d6a96a674b8ceb1a8e6e8be720891346c9711e969e377c96637fd48`. Full receipts are under the [derived root](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_02b), one `capture.parity.json` per capture.

## Native replay and losses

The existing C++ engine binary SHA256 is `82df5b196d9df53a417f5a4b01139ce3b181b56f72be2715447b46ffff9ec8db`; repository HEAD at the pilot was `4e45888aec7bd35e990a5df0743f25a03d6107eb`. The binary hash, rather than HEAD alone, identifies the executable actually used. Both offline replays used `flow_features.v2`, 60-second flow idle timeout, 100,000 active-flow capacity, 4,096 feature-queue capacity, local file sinks, and unpaced packet replay. No packets were sent to an interface. Native v2 requires nondecreasing capture-order IAT within a flow.

| Measure | Benign admin | SMB attack capture |
|---|---:|---:|
| Packets received / processed IPv4 | 8,908 / 8,130 | 112,746 / 112,159 |
| Unsupported: IPv6 + non-IP | 24 + 754 = 778 | 2 + 585 = 587 |
| Malformed / truncated / IPv4 fragments | 0 / 0 / 0 | 0 / 0 / 0 |
| Flows created / native records written | 3,656 / 3,656 | 9,545 / 9,536 |
| Feature generation failures | 0 | 9 |
| Feature queue overflows / records dropped / write failures | 0 / 0 / 0 | 0 / 0 / 0 |
| Valid F0 (9) / F1 (20) projections | 3,656 / 3,656 | 9,536 / 9,536 |
| Rejected F0 / F1 projections | 0 | 0 |

The parser supports the selected Ethernet/IPv4 packets; it excludes IPv6 and non-IP. It has no IPv4 fragment reassembly, but complete pilot scans found zero IPv4 fragments. The independent [flow-loss audit](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_02b/phase02b-20261216-c/genis-v1-attack-bruteforce-smb/flow_loss_audit.json) reconstructs all 9,545 SMB flow IDs. Exactly nine absent IDs each have one within-flow timestamp reversal; all nine are TCP to port 445 from `192.168.132.99` to `192.168.130.10`. This explains the engine's nine feature-generation failures. The benign audit finds no absent ID. There was no attempt to sort timestamps or invent the nine missing vectors. **SMB replay admission is BLOCKED.**

The receipt collector tailed complete native JSONL records during process execution and stamped UTC nanoseconds, monotonic nanoseconds, ordinal, stream epoch, flow ID, capture/session and raw-record hash. Post-run comparison found exact receipt/record parity for 3,656 benign and 9,536 SMB records. Of these, 570 and 2,448 respectively were observed while the process was still active; the remainder were stamped when their complete lines became visible to the collector shortly after the fast replay exited. This is an availability observation, not an inferred packet `last_seen`. A prior exploratory collector run had one transient line-read race; the final run `phase02b-20261216-c` rereads a complete line before stamping and has zero invalid, duplicate or missing receipts.

Artifacts for each capture under [run c](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_02b/phase02b-20261216-c): `native_features_v2.jsonl`, `observation_receipts.jsonl`, `replay_report.json`, `flow_loss_audit.json`, and `dataset/{features,labels,provenance}.parquet`. The feature table has exactly 20 float64 predictor fields plus a join-only `observation_id`; addresses, ports, protocol, labels, schedules and capture identity are kept outside predictors. The three Parquet tables have equal per-capture row counts. There was no scaling, sampling or fitting.
