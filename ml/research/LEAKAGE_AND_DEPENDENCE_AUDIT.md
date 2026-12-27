# Leakage and dependence audit

The audit found no shared source annotation references or observation fingerprints across the admitted January training and selection union and February. It verified all February L16 index histories against eligible earlier native receipts. It also found repeated predictors and endpoint populations, and a verified use of source-alignment status in deciding what a sequence may see. These findings limit what the 99.981% frozen recall establishes. [Overlap, feature and sequence audit](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06c/audit/audit.json) · [Phase 6A native dataset report](FEBRUARY_NATIVE_DATASET_REPORT.md)

## What the models receive

The ordered float32 schema is exactly the following 19 columns.

| Position | Input | Position | Input |
| ---: | --- | ---: | --- |
| 1 | `duration_seconds` | 11 | `min_direction_mean_ipv4_bytes` |
| 2 | `packet_count` | 12 | `max_direction_mean_ipv4_bytes` |
| 3 | `packets_per_second` | 13 | `rst_packet_fraction` |
| 4 | `minor_direction_packet_fraction` | 14 | `initial_syn_packet_fraction` |
| 5 | `mean_ipv4_packet_bytes` | 15 | `syn_ack_packet_fraction` |
| 6 | `ipv4_direction_byte_imbalance` | 16 | `ack_only_packet_fraction` |
| 7 | `syn_packet_fraction` | 17 | `tcp_handshake_started` |
| 8 | `fin_packet_fraction` | 18 | `tcp_syn_ack_seen` |
| 9 | `byte_count` | 19 | `tcp_handshake_completed` |
| 10 | `bytes_per_second` | | |

The matrices and scoring source separate targets, family, timestamps, annotation keys and endpoint identities from the predictor vector. The endpoint pair affects the temporal model through sequence retrieval. The LSTM also receives prefix lengths through packed sequences. Recomputed January training means and standard deviations after the sealed log1p transform match both accepted normalizers, including the floor. The logistic scaler is part of the January-fitted pipeline. Raw fusion operates on frozen component scores. Percentile fusion uses an earlier, separate January selection reference for empirical ranks. The February scoring code loads these artifacts and uses the saved January parameters. The saved-score audit found no evidence of fitting preprocessing to February labels or directly incorporating a target column. [Scoring contract](NATIVE_HELDOUT_EVALUATION_PROTOCOL.md) · [Tabular fitting pipeline](../src/intriqo_ml/research/unsw_native_fit_v3.py) · [Phase 5C history rebuild](PHASE_05C_HANDOFF.md)

## Verified history and annotation dependence

January context construction and February qualification condition history eligibility on **EXACT** source alignment and the quarantine ledger. Exactness depends on source and GT evidence. A known positive requires covering GT, and an apparent benign record with conflicting GT is excluded. The numeric target value is outside the model inputs, but this screening can alter which observations enter windows and the class-conditional distribution of sequence starts. It is an annotation-dependent research cohort and context gate. The audit did not estimate the effect of a deployable, annotation-independent history pipeline. January's two authorized sequence contexts contain 381,009 and 74,058 rows respectively, with zero additional non-target context rows. February admitted 965,892 out of 1,017,113 native observations, leaving 51,221 excluded. [January context builder](tools/phase05b_prepare.py) · [February eligibility gate](../src/intriqo_ml/research/unsw_february_corpus.py) · [Source alignment rules](../src/intriqo_ml/research/unsw_alignment.py)

The February L1 row index and all 16 L16 positions, valid lengths and masks match an independent predecessor reconstruction. It uses increasing receipt ordinal within acquisition, engine and unordered endpoint pair. This acquisition contains one engine scope and 145 endpoint pairs, with 145 cold starts and 963,771 full windows. The immediate history predecessor is an eligible attack for 3,401 benign observations. This measures class adjacency after scoring and alignment, with no label supplied to the model. At least 339,437 adjacent receipts reverse first-packet order. That ordering is compatible with asynchronous retirement of flows of different lengths. It prevents interpreting receipt history as a fixed time horizon. Existing reset tests cover different scopes, and the saved January arrays pass ordered-index, target-alignment and prefix checks. [Temporal replay clock contract](TEMPORAL_REPLAY_CONTRACT.md) · [History and dependence counts](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06c/audit/audit.json)

## Recurrence and validation limits

Independent January-to-February joins found 304,202 February rows sharing exact float32 vectors and 3,634 sharing bare connection keys with January training or selection. Zero shared source annotation references agrees with Phase 6A, which also verified zero exact observation fingerprints. Fingerprints include packet times, lifecycle reason, canonical connection and vector, so a new observation can share the same predictors and endpoints. The February labels themselves include 508 distinct vectors that occur in both classes, across 9,316 rows. At least 3,907 primary FPs share an exact vector with January. Exact predictor matches can reflect coarse or repeated traffic behavior and do not establish duplicate packet capture or identical histories. Endpoint concentration, matching feature vectors and repeated assignment in the same UNSW-NB15 laboratory are plausible shortcuts even when individual records differ. [Vector and overlap counts](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06c/audit/audit.json)

The qualified February replay recorded 427 flows spanning a chunk boundary. Native idle expiry, first-to-last packet duration, and agreement with a source segmentation rule can favor specific flows. The eligible February population consists of idle-expired records. The original replay also emitted 1,817 shutdown flushes before qualification. Receipt/segmentation artifacts remain a plausible contribution to separation. The successful receipt checks and absence of a chronological mismatch in the saved context reconstruction provide evidence against accidental future-row insertion. Alternative segmentation and the inclusion of live idle-maintenance events were outside these observations. [Native corpus and exclusions](FEBRUARY_NATIVE_DATASET_REPORT.md) · [Replay contract](TEMPORAL_REPLAY_CONTRACT.md)

The January grouped attack-bearing validation gate remains blocked because the 9,691 admitted training attack observations form one conservative connected component. February contributes one selected laboratory acquisition, with reused entities, co-occurring attacks, and overlapping L16 histories. Hours, connection tuples, annotation rows and families give descriptive subdivisions. Independent attack episodes and acquisition replicates are insufficient for inferential comparisons. There are no flow-level significance tests or independent-network or previously unseen family claims. [January training handoff](PHASE_05B_HANDOFF.md) · [Chronological and group outcomes](FALSE_POSITIVE_ANALYSIS.md)



Among consecutive benign-to-benign receipts within the same endpoint pair, 20,890 of 21,020 observations following an alert also alert (99.38%). Among the 889,406 following a quiet benign receipt within the pair, 128 alert (0.014%). In the global receipt order, the analogous counts are 821 of 22,867 (3.59%) and 22,124 of 841,516 (2.63%). The exact vector repeats across 1,673 within-pair consecutive transitions and across 250 global consecutive transitions. These different transition rates describe strong clustering by pair. A transition can share its current row with the next transition's predecessor, so neither set provides independent trials. [Receipt and pair transitions](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06c/audit/audit.json)

