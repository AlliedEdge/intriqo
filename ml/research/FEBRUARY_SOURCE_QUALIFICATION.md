# February source qualification

The recovered inventory contains **27 numbered files** and **52,596,090,402 expected bytes**. Every path is present at its expected size. The source scan read all 27 files and found **26 structurally complete chunks**. Chunk 27 ends inside a packet body. Two parsers agreed on the **1,067,724** complete records preceding that error. A matching file size therefore did not establish capture integrity. The source inventory supplies remote file identities and sizes. The recorded SHA-256 values are local measurements.

The frozen continuity rule admits the complete **chunks 1–26** as one prefix of **52,000,015,906 bytes** and **91,492,190 packets**. It excludes all of chunk 27, including its readable prefix. Chunk 27's full-file SHA-256 is `02fcf0fecf1573b4ee8f697fef6a4f54ce8efd5b02b3442c5d10d3da0553e52a`. The invalid tail fell outside the replay inputs. [Source scan](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06a/source_scan.json) · [Chunk 27 exclusion](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06a/chunk27_exclusion.json)

| Check | Observed evidence |
|---|---|
| Capture type | Classic little-endian PCAP with Linux cooked capture v1, datalink 113, and microsecond ticks in every admitted chunk |
| Ordering | All 26 had strict chronological status. The gaps between adjacent admitted timestamp ranges were 1–2,046 µs |
| Actual UTC extent | 2015-02-18 00:23:27.658518 to 12:21:08.885468 |
| February file aliases | Zero across all 27 complete-file digests |
| January file aliases | Zero against 34 distinct hashes available in the earlier source receipts |
| Cross-chunk timestamp-bearing packet identity | Strictly disjoint capture ranges rule out an exact duplicate carrying the same timestamp across admitted chunks |
| Excluded tail context | Chunk 27 starts 887 µs after the end of chunk 26. The truncation, rather than its clock position, triggered exclusion |
| Full inventory scan resources | 181.35 s elapsed. Parent and child peak RSS were each 34,820 KiB |

The folder names the lab acquisition February 17. Its observed PCAP extent lies on February 18 UTC. The annotation index uses measured UTC packet bounds with the frozen one-second allowance. This covers acquisitions that span midnight without treating the folder name as a date filter.

January and February have distinct capture identities and disjoint evaluation and development intervals within the same lab. The file audit covers the available January digests and does not imply hash coverage for all 53 January inventory entries. The separate observation and annotation audit covers the authorised January training and selection populations. Exact feature-vector reuse is reported there separately from recorded-observation identity.

Phase 2A inspected the first 10,000 records of February chunk 1 structurally. Phase 4A displayed one February row from each of CSV 3 and 4 and read one February row each from CSV 2 and attack GT while delimiting January. February remains reserved and unscored with that pre-access history. [Original deviation receipt](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_04a/february_access_deviation_v1.json)
