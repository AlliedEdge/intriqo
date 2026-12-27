"""Verify saved selection joins and prospectively partition benign support."""

import os, json
from pathlib import Path
from collections import defaultdict, Counter
import numpy as np
import pyarrow.parquet as pq
from intriqo_ml.research.native_ensemble import (
    verify,
    aligned,
    F1_NO_IAT,
    SequenceBuilder,
)

O = Path(os.environ["INTRIQO_PHASE05C_ROOT"])
DATA = Path(os.environ.get("INTRIQO_PHASE05C_DATA_ROOT", str(O.parent)))
R = DATA
B = R / "phase_05b"
D = R / "phase_04d"
N = R / "phase_04c/prefix31-isolated-v1"
P = json.loads((O / "protocol_v1_1.json").read_text())
verify("research/ENSEMBLE_PROTOCOL.md", P["protocol_sha256"])
if (O / "manifest.json").exists():
    raise FileExistsError("use an unused output directory")
artifacts = {}


def bind(path, h):
    verify(path, h)
    artifacts[str(path.relative_to(R))] = h
    return path


def read(p):
    return json.loads(p.read_text())


for f, h in P["parents"].items():
    bind(R / f, h)
d = read(D / "frozen_models.json")
b = read(B / "frozen_artifacts.json")
matrix = R / "phase_04c/prefix31-f1-matrices-v1"
m = read(bind(matrix / "matrix_manifest.json", d["matrix_manifest_sha256"]))
p = read(bind(B / "protocol.json", b["protocol_sha256"]))
seal = read(bind(B / "sequence_manifest.json", b["sequence_manifest_sha256"]))
path = matrix / "model_selection.parquet"
assert (
    m["files"]["model_selection"]["sha256"]
    == p["input_sha256"][str(path.relative_to(R))]
)
t = pq.read_table(bind(path, m["files"]["model_selection"]["sha256"]))
ids = t["observation_id"].to_pylist()
assert len(ids) == len(set(ids)) == 74058 and not t["binary_target"].to_numpy().any()
assert (
    list(F1_NO_IAT)
    == d["ordered_features"]
    == m["ordered_features"]
    == t.column_names[1:-2]
)
x = np.column_stack([t[k].to_numpy() for k in F1_NO_IAT])
assert x.dtype == np.float32 and np.isfinite(x).all()
for k in ("rf_cpu", "xgb_cuda"):
    info = d["models"][k]
    bind(Path(info["model_path"]), info["model_sha256"])
    bind(Path(info["fit_report_path"]), info["fit_report_sha256"])
    pred = pq.read_table(
        bind(
            D / k / "model_selection_predictions.parquet",
            info["selection_predictions_sha256"],
        )
    )
    values = aligned(
        ids, pred["observation_id"].to_pylist(), pred["probability_attack"].to_numpy()
    )
    np.save(O / ("rf.npy" if k == "rf_cpu" else "xgb.npy"), values)
for k, info in b["models"].items():
    folder = B / k
    report = read(bind(folder / "training_report.json", info["report_sha256"]))
    bind(folder / "final.pt", info["model_sha256"])
    bind(folder / "selection_scores.npy", info["score_sha256"])
    bind(folder / "normalisation.npz", report["normalisation_sha256"])
for f, h in seal["files"].items():
    if f.startswith("model_selection"):
        bind(B / f, h)
context, w, l, y = [
    np.load(B / f"model_selection_{name}.npy")
    for name in ("context", "windows", "lengths", "labels")
]
assert np.array_equal(y, t["binary_target"].to_numpy()) and np.array_equal(
    context[w[:, -1]], x
)
assert np.array_equal(np.sort(w[:, -1]), np.arange(len(ids)))
report = read(N / "partition_report.json")


def metadata(name):
    table = pq.read_table(
        bind(N / name, report["tables"][name]["sha256"]),
        filters=[("observation_id", "in", ids)],
    )
    mapping = {k: i for i, k in enumerate(table["observation_id"].to_pylist())}
    assert len(mapping) == table.num_rows == len(ids)
    return table.take([mapping[k] for k in ids]).to_pylist()


rows = metadata("provenance.parquet")
evidence = metadata("alignment_evidence.parquet")
order = np.argsort([v["ingest_ordinal"] for v in rows])
builder = SequenceBuilder(length=16)
index = {}
pairs = []
for v in rows:
    pairs.append(tuple(sorted((v["src_ip"], v["dst_ip"]))))
for j, i in enumerate(order):
    v = rows[i]
    index[ids[i]] = j
    _, _, prefix = builder.push(
        observation_id=ids[i],
        session=v["parent"],
        epoch=v["engine_instance_id"],
        partition="model_selection",
        entity=pairs[i],
        ordinal=v["ingest_ordinal"],
        features=x[i],
        shutdown=v["export_reason"] == "shutdown_flush",
    )
    assert (
        len(prefix) == l[i]
        and np.array_equal(w[i, -len(prefix) :], [index[k] for k in prefix])
        and (w[i, : 16 - len(prefix)] == -1).all()
    )
first = np.array([np.datetime64(v["first_seen"].rstrip("Z"), "ns") for v in rows])
last = np.array([np.datetime64(v["last_seen"].rstrip("Z"), "ns") for v in rows])
mid = len(order) // 2
cut = first[order[mid]]
side = np.zeros(len(ids), "i1")
side[order[:mid]] = 1
side[order[mid:]] = 2
side[
    ((side == 1) & (last >= cut - np.timedelta64(120, "s")))
    | ((side == 2) & (first <= cut + np.timedelta64(120, "s")))
] = 0
counts = [int((side == 0).sum())]
hist = defaultdict(Counter)
for i in np.flatnonzero(side):
    hist[pairs[i]][side[i]] += 1
for i in np.flatnonzero(side):
    c = hist[pairs[i]]
    if side[i] != (1 if c[1] >= c[2] else 2):
        side[i] = 0
counts.append(int((side == 0).sum()))


def groups(i):
    return [("pair", pairs[i]), ("tuple", rows[i]["tuple_group"])] + [
        ("source", k) for k in evidence[i]["source_rows"]
    ]


def overlap():
    early, late = [
        {g for i in np.flatnonzero(side == s) for g in groups(i)} for s in (1, 2)
    ]
    return early & late


common = overlap()
for i in np.flatnonzero(side):
    if any(g in common for g in groups(i)):
        side[i] = 0
counts.append(int((side == 0).sum()))
membership = side.copy()
# Keep only complete original prefixes. Exclusions propagate along history.
for i in order:
    if side[i] and np.any(side[order[w[i, -int(l[i]) :]]] != side[i]):
        side[i] = 0
assert not overlap()
support = [int((side == k).sum()) for k in (0, 1, 2)]
if min(support[1:]) > 0:
    assert last[side == 1].max() < first[side == 2].min()
original_support = support
side = membership
assert not overlap()
support = [int((side == k).sum()) for k in (0, 1, 2)]
if min(support[1:]):
    assert last[side == 1].max() < first[side == 2].min()
rebuilt = np.full_like(w, -1)
valid = np.zeros_like(l)
for tag in (1, 2):
    reset = SequenceBuilder(length=16)
    for i in order:
        if side[i] != tag:
            continue
        v = rows[i]
        _, _, prefix = reset.push(
            observation_id=ids[i],
            session=v["parent"],
            epoch=v["engine_instance_id"],
            partition=str(tag),
            entity=pairs[i],
            ordinal=v["ingest_ordinal"],
            features=x[i],
        )
        rebuilt[i, -len(prefix) :] = [index[k] for k in prefix]
        valid[i] = len(prefix)
        assert all(side[order[index[k]]] == tag for k in prefix)
np.save(O / "rebuild.npy", rebuilt)
np.save(O / "valid.npy", valid)
result = dict(
    complete_original_support=original_support,
    rebuild_cold=[int(sum(valid[side == s] == 1)) for s in (1, 2)],
    support_excluded_reference_selection=support,
    cumulative_excluded=counts,
    split_time=str(cut),
    shared_groups=len(overlap()),
    cold=int((l == 1).sum()),
    independent_reference=min(support[1:]) >= 5000,
    unique_ids=len(ids),
    reconstructed_windows=len(order),
    pairs=len(set(pairs)),
)
print(result)
np.save(O / "side.npy", side)
np.save(O / "ids.npy", np.asarray(ids))
np.save(O / "features.npy", x)
(O / "inputs.json").write_text(
    json.dumps(dict(artifacts=artifacts, audit=result), indent=2)
)
