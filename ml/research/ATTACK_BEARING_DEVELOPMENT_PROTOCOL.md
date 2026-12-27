# Phase 5A attack-bearing development protocol

This is a separately named development-only audit inside the original 381,009-row January training population. No Phase 4D fitted predictions are used. February and consumed diagnostic populations are excluded. Historical admission decisions remain unchanged.

Before candidate assignments or model experiments, `phase_05a/split_protocol.json` fixed the algorithm and support minima. Join the original training IDs to native provenance and source/GT identities. Form transitive components through connection tuples, unordered endpoint pairs, source annotation identities and GT identities. Conservatively merge attack observation intervals separated by at most 120 seconds into episode proxies, then join all observations in each episode. Endpoint grouping also prevents the same sequence entity crossing folds. These proxies are not independently annotated attack campaigns.

Chronological cuts are 25%, 50%, and 75% of the training event-time extent. Keep an entire component on a side only if its entire observation interval lies outside a 120-second embargo around the cut. Drop crossing components and overlapping windows. Each fitting and validation side requires at least 100 benign, 100 attacks and two separable episode components. The alternative `group-held-out exploratory v1` assigns sorted whole components by index modulo five, with no row randomization; it requires the same class and episode minima and makes no temporal generalisation claim.

## Observed support

All 9,691 attacks fall in **one conservative connected episode proxy**, spanning 1421927438130580000 to 1421934448400334000 ns. There are 102 total connected groups and one attack-bearing group after closure. This certifies **no pair of independently separable attack episodes under this protocol**; it does not prove the acquisition contained only one real attack campaign.

| Candidate | Fit benign / attack | Validation benign / attack | Excluded |
|---|---:|---:|---:|
| 25% chronology | 0 / 0 | 1 / 0 | 381,008 |
| 50% chronology | 4,988 / 9,691 | 0 / 0 | 366,330 |
| 75% chronology | 4,988 / 9,691 | 0 / 0 | 366,330 |
| Group-held-out exploratory | 295,672 / 9,691 | 75,646 / 0 | 0 |

Persistent entity groups cause extensive chronological exclusions. Relaxing grouping simply to obtain positive validation support would not establish independent episodes. The exploratory assignment is also not defensible as attack-bearing validation under the frozen gate. `development_assignments.parquet` preserves every observation's group and proposed assignment; `split_feasibility.json` records exact supports and exclusions.

**Readiness: BLOCKED for attack-bearing folds and substantive native LSTM fitting.** No substantive model experiment was launched. A future protocol would need independently justified episode provenance or new qualified development sessions; these results remain research within one acquisition.
