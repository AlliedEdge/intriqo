# Phase 7B runtime benchmark

The RTX 4050 laptop ran the frozen CPU RF, CUDA XGBoost and CUDA LSTM-L16 in the existing two Python environments. A local FastAPI instance acknowledged observations on the disposable PostgreSQL 18 event and audit path. The final smoke test separately checks committed receipts. The benchmark uses repeated, independently identified copies of measurements from the repository's five-flow synthetic C++ fixture. The parity run uses 512 verified Phase 5C development windows. [Benchmark driver](tools/phase07b_benchmark.py) · [Parity driver](tools/phase07b_parity.py) · [Raw benchmark results](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07b/benchmark.jsonl)

## Burst of 1,024 receipts

The worker used input and output queues of 1,024 each and a 5 ms collection wait. All requests reached the configured width and all 7,168 observations were acknowledged. Each width recorded zero delivery failures and zero dropped observations. Throughput is acknowledged receipts divided by wall time across the warm burst. It includes parsing, the SQLite reservation, CUDA calls, HTTP, PostgreSQL and acknowledgement verification.

| Batch | Ack/s | Receipt → acknowledgement p50/p95/p99 ms | Receipt → preparation complete p50/p95/p99 ms | Peak summed RSS MiB | Peak device VRAM MiB |
| ---: | ---: | --- | --- | ---: | ---: |
| 1 | 11.38 | 48953.0/85203.2/88935.2 | 48812.2/85082.2/88801.9 | 1801 | 290 |
| 8 | 81.82 | 6637.2/11991.9/12423.2 | 4934.7/9285.1/9839.3 | 1919 | 310 |
| 32 | 89.22 | 6150.7/11003.5/11392.7 | 2340.2/4305.0/4476.8 | 1955 | 310 |
| 64 | 97.07 | 5735.6/10072.4/10456.3 | 1910.4/3502.2/3603.2 | 1956 | 310 |
| 128 | 100.23 | 5130.9/9686.5/10124.1 | 1752.1/3082.7/3189.8 | 1957 | 310 |
| 256 | 95.55 | 5529.3/10222.2/10614.0 | 1671.0/2921.9/3019.4 | 1960 | 310 |
| 512 | 88.81 | 6418.8/11110.0/11440.4 | 1676.5/2863.0/2959.4 | 1965 | 312 |

Timing starts at the worker's staged receipt and ends on verified REST acknowledgement. The queue measurement includes receipt wait, batch collection and preparation through history packing. Raw records also give batch inference and HTTP request percentiles. RSS sums the worker and its inference descendants, including shared pages that can be counted more than once. GPU sampling measures whole-device VRAM. API and database RAM are outside this RSS measurement. The burst's largest observed rate was 100.23/s at width 128, with p95 about 9.69 seconds under this arrival pattern.

## Paced load

At eight arrivals/s, the singleton run acknowledged all 128 receipts with p50/p95/p99 of 70.5/108.4/119.5 ms. At 36 arrivals/s, each of the six larger caps acknowledged all 384 receipts, sustaining 35.73–35.84 acknowledgements/s over the measured runs. Realized maximum widths were four to six. Total p95 ranged from 149.3 to 193.5 ms. At 60 arrivals/s, the runs acknowledged all 512 receipts for each cap at 44.57–59.48/s after drain. Total p95 ranged from 196.5 to 2,935.1 ms, with burst-dependent batching and delivery backlogs. These are short, host-local paced runs. Long-duration capacity, WAN delivery, the default API rate limit and mixed operational workloads require separate measurement. [8/s](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07b/steady1.jsonl) · [36/s](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07b/steady.jsonl) · [60/s](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07b/paced.jsonl)

## Numerical parity

The seven widths use identical ordered, already-frozen feature windows and the exact inclusive float32 threshold of `0.38190826773643494`. Counts compare each run to the 512 saved development scores.

| Batch | RF changed | XGB changed | LSTM changed | Combined changed | Maximum absolute combined delta | Decisions changed |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 512 | 0 | 0 | 0 | 0 | 0 | 0 |
| 256 | 0 | 0 | 507 | 185 | 0.00032061338 | 0 |
| 128 | 0 | 0 | 507 | 185 | 0.00032061338 | 0 |
| 64 | 0 | 0 | 506 | 184 | 0.00032061338 | 0 |
| 32 | 0 | 0 | 377 | 83 | 0.00028455257 | 0 |
| 8 | 0 | 0 | 257 | 40 | 6.6965818e-05 | 0 |
| 1 | 0 | 0 | 506 | 186 | 0.00025005639 | 0 |

Width 512 reproduced this saved batch exactly. Grouping at other widths changed constituent and combined values. The zero flips in these 512 windows give no decision-equivalence guarantee for arbitrary live rows. Keep singleton as the default and larger groups behind `--experimental-batch`. The throughput test uses synthetic causal histories, whereas the parity test uses development windows qualified offline. Both use the original model and threshold. Independent-network validation remains blocked. [Parity results](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07b/parity.json) · [Startup and reproduction](PHASE_07B_HANDOFF.md)
