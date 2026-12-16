# Corrected CIC benchmark feature contract v1

Frozen 2026-12-16 before fitting. This is **Track A**, `cic_benchmark.v1`; it has no native F0/F1 equivalence or production loader compatibility. Exact ordered columns are in [the configuration](../configs/research/cic_benchmark_v1.json). Predictors are finite `float32` derived directly from the corrected CICFlowMeter CSV fields. Invalid, missing and infinite required predictors are quarantined, not imputed or clipped. Negative values are retained where the corrected exporter uses them as sentinels (for example TCP window values); no learned transform is applied before splitting.
The exact ordered 91-column CSV header is pinned as SHA256 `c7d43a74176c2dc393de642585161f67ed1c6ede62cd4965889e8ccd3c8632a2` over compact UTF-8 JSON of header names.

**B0 (18 columns)** uses flow duration (microseconds); forward/backward packet and byte totals; directional mean packet lengths (bytes); flow packet rate (packets/s); flow and directional mean/std IAT (microseconds); FIN/SYN/RST/ACK/PSH flag counts; and down/up ratio. These describe traffic behaviour but can still encode CICFlowMeter and lab artifacts. The primary baselines share B0.

**B1 (43 columns)** adds directional packet length min/max/std, byte rate, flow and directional IAT extrema and std, aggregate packet length min/max/mean/std, initial TCP window bytes, and active/idle mean/std. B1 is frozen for later ablations; no B1 model is selected in this baseline run. Related packet/rate/IAT fields are algebraically redundant; inspect development training only before future feature selection.

The following names are exact CSV headers. Definitions are the corrected CICFlowMeter aggregate semantics; packet lengths represent that exporter's packet-length convention and are **not** native Intriqo IPv4 total lengths.

| Set | Exact columns | Definition; unit |
|---|---|---|
| B0 | `Flow Duration` | First-to-last flow duration; microseconds |
| B0 | `Total Fwd Packet`, `Total Bwd packets` | Directional packet counts; packets |
| B0 | `Total Length of Fwd Packet`, `Total Length of Bwd Packet` | Directional summed packet lengths; bytes |
| B0 | `Fwd Packet Length Mean`, `Bwd Packet Length Mean` | Directional mean packet length; bytes |
| B0 | `Flow Packets/s` | Flow packet rate; packets/second |
| B0 | `Flow IAT Mean`, `Flow IAT Std` | Mean and standard deviation of flow interarrival time; microseconds |
| B0 | `Fwd IAT Mean`, `Bwd IAT Mean` | Directional mean interarrival time; microseconds |
| B0 | `FIN Flag Count`, `SYN Flag Count`, `RST Flag Count`, `ACK Flag Count`, `PSH Flag Count` | TCP flag occurrences; counts |
| B0 | `Down/Up Ratio` | Backward-to-forward packet ratio; dimensionless |
| B1 extra | `Fwd Packet Length Max`, `Fwd Packet Length Min`, `Fwd Packet Length Std`, `Bwd Packet Length Max`, `Bwd Packet Length Min`, `Bwd Packet Length Std` | Directional packet length extrema and standard deviations; bytes |
| B1 extra | `Flow Bytes/s` | Flow byte rate; bytes/second |
| B1 extra | `Flow IAT Max`, `Flow IAT Min`, `Fwd IAT Std`, `Fwd IAT Max`, `Fwd IAT Min`, `Bwd IAT Std`, `Bwd IAT Max`, `Bwd IAT Min` | Flow/directional interarrival extrema or standard deviations; microseconds |
| B1 extra | `Packet Length Min`, `Packet Length Max`, `Packet Length Mean`, `Packet Length Std` | Aggregate packet length statistics; bytes |
| B1 extra | `FWD Init Win Bytes`, `Bwd Init Win Bytes` | Initial TCP advertised window values; bytes or exporter sentinel |
| B1 extra | `Active Mean`, `Active Std`, `Idle Mean`, `Idle Std` | Active/idle period statistics; microseconds |

Excluded from both: `id`, `Flow ID`, IPs, ports, protocol encoding, absolute `Timestamp`, day/filename/row identity, `Label`, `Attempted Category`, source attack schedule, subflow/bulk fields, ICMP type/code, and other fields not explicitly allowlisted. Labels, day and exact source-row hash live in separate provenance tables. The model input loader must use only the ordered allowlist. Some B0/B1 concepts (duration, packet counts, IAT) have native analogues, but CICFlowMeter packet-length semantics, flow segmentation, direction, timing and flags have not been demonstrated to match Intriqo. Never load this estimator in the native worker.

Binary mapping `cic_benchmark.binary.v1`: exact `BENIGN → 0`; exact non-attempted attack labels in the config → 1. The authors' [correction documentation](https://intrusion-detection.distrinet-research.be/CNS2022/CICIDS2017.html) gives varied meanings to “Attempted”, including no malicious payload, attack artifact and failed implementation. Every allowlisted ` - Attempted` source label is excluded from the primary target and preserved for a later sensitivity experiment. An unlisted label fails preparation. Multiclass remains secondary, requiring group support.
