"""Descriptive analysis of consumed records. Read-only joins, no estimator imports."""

import argparse
import sqlite3
from pathlib import Path
import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.compute as pc
import pyarrow.parquet as pq

from intriqo_ml.research.unsw_post_evaluation import (
    ROOT,
    population,
    sha,
    verify,
    read,
    save,
    csvout,
    block_ns,
    distribution,
    distance,
)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def align(table, ids):
    keys = table["observation_id"]
    pos = pc.index_in(ids, value_set=keys)
    require(
        not pos.null_count
        and pc.count_distinct(keys).as_py() == len(keys)
        and pc.count_distinct(ids).as_py() == len(ids),
        "Non-bijective target join",
    )
    return table.take(pos)


def predecessor(pair):
    i = np.arange(len(pair))
    return pd.Series(i).groupby(pair, sort=False).shift(fill_value=-1).to_numpy()


def check_history(pair, windows, lengths):
    require(windows.shape == (len(pair), 16), "Window shape")
    prev = predecessor(pair)
    expected = np.arange(len(pair))
    for col in windows.T[::-1]:
        require(
            np.array_equal(col, expected),
            "History scope, order, reset or padding mismatch",
        )
        expected = np.where(expected < 0, -1, prev[expected])
    require(
        np.array_equal(lengths, (windows >= 0).sum(axis=1)), "Incorrect prefix lengths"
    )
    return prev


def matrix(t, columns):
    require(
        t.column_names[1:20] == columns and len(columns) == 19,
        "Unexpected feature order",
    )
    x = np.column_stack([t[k].to_numpy() for k in columns])
    require(x.dtype == np.float32 and np.isfinite(x).all(), "Invalid predictor")
    return x


def rows(t, name):
    return t[name].to_numpy()


def dense(t, name):
    return np.stack(rows(t, name))


def metadata(p, e, ids):
    cols = [
        "parent",
        "engine_instance_id",
        "src_ip",
        "dst_ip",
        "protocol",
        "export_reason",
        "tuple_group",
        "first_seen",
        "last_seen",
        "ingest_ordinal",
    ]
    t = align(pq.read_table(p, columns=["observation_id", *cols]), ids)
    d = t.select(cols).to_pandas()
    for col in ["first_seen", "last_seen"]:
        d[col] = (
            pd.to_datetime(d[col], utc=True)
            .astype("datetime64[ns, UTC]")
            .astype("int64")
        )
    require(
        d.ingest_ordinal.is_monotonic_increasing and d.ingest_ordinal.is_unique,
        "Nonmonotone receipt",
    )
    a, b = d.src_ip.to_numpy(), d.dst_ip.to_numpy()
    d["pair"] = pd.factorize(
        pd.MultiIndex.from_arrays(
            [
                d.parent,
                d.engine_instance_id,
                np.where(a < b, a, b),
                np.where(a < b, b, a),
            ]
        )
    )[0]
    ev = align(pq.read_table(e), ids)
    for key in ["source_rows", "gt_rows"]:
        col = ev[key].combine_chunks()
        d[key] = pc.list_value_length(col).to_numpy()
        flat = pc.list_flatten(col).to_numpy(zero_copy_only=False)
        owner = pc.list_parent_indices(col).to_numpy()
        if key == "source_rows":
            require((d[key] > 0).all(), "Missing source")
            d["source"] = flat[col.offsets.to_numpy()[:-1]]
            d["file"] = d.source.str.split(":").str[0]
        else:
            d["gt"] = ""
            idx = np.flatnonzero(d[key].to_numpy())
            d.loc[idx, "gt"] = flat[col.offsets.to_numpy()[idx]]
        d[key + "_reuse"] = (
            np.bincount(
                owner, weights=pd.Series(flat).duplicated(keep=False), minlength=len(d)
            )
            > 0
        )
    d["orientation"] = rows(ev, "orientation")
    return d


def january(root, part, cols, pins):
    def pin(path):
        pins[str(path.relative_to(root))] = sha(path)
        return read(path)

    base = root / "phase_04c"
    mat = base / "prefix31-f1-matrices-v1"
    iso = base / "prefix31-isolated-v1"
    manifest = pin(mat / "matrix_manifest.json")
    tables = pin(iso / "partition_report.json")["tables"]
    t = pq.read_table(
        verify(mat / f"{part}.parquet", manifest["files"][part]["sha256"])
    )
    x = matrix(t, cols)
    ids = t["observation_id"].combine_chunks()
    y = rows(t, "binary_target")
    require(
        (len(y), int(y.sum()))
        == ((381009, 9691) if part == "training" else (74058, 0)),
        "January support",
    )
    d = metadata(
        *(
            verify(iso / k, tables[k]["sha256"])
            for k in ("provenance.parquet", "alignment_evidence.parquet")
        ),
        ids,
    )
    folder = root / "phase_05b"
    frozen = pin(folder / "frozen_artifacts.json")
    seq = read(
        verify(folder / "sequence_manifest.json", frozen["sequence_manifest_sha256"])
    )["files"]

    def seqfile(name):
        key = f"{part}_{name}.npy"
        return np.load(verify(folder / key, seq[key]))

    w, ctx, lengths = map(seqfile, ["windows", "context", "lengths"])
    require(
        np.array_equal(seqfile("labels"), y) and np.array_equal(x, ctx[w[:, -1]]),
        "January context changed",
    )
    require(
        np.all(np.diff(w, axis=1)[w[:, :-1] >= 0] > 0)
        and np.array_equal((w >= 0).sum(1), lengths),
        "Bad context order",
    )
    d["length"] = lengths
    d["y"] = y
    pins[part + "_context_rows"] = len(ctx)
    pins[part + "_extra_context"] = len(ctx) - len(y)
    if part == "training":
        for k, h in frozen["models"].items():
            report = read(
                verify(folder / k / "training_report.json", h["report_sha256"])
            )
            n = np.load(
                verify(folder / k / "normalisation.npz", report["normalisation_sha256"])
            )
            temp = x.copy()
            idx = n["log_columns"]
            temp[:, idx] = np.log1p(temp[:, idx])
            require(
                np.array_equal(temp.mean(0, dtype="d").astype("f"), n["mean"])
                and np.array_equal(
                    np.maximum(temp.std(0, dtype="d").astype("f"), 1e-6), n["std"]
                ),
                "Training moments differ",
            )
        pins["log_columns"] = idx.tolist()
    return ids, x, d


def saved_selection(root, receipt, ids, pins):
    base = root / "phase_04d"
    path = base / "frozen_models.json"
    pins["phase_04d/frozen_models.json"] = sha(path)
    models = read(path)["models"]
    s = {}
    for k in ["lr_cpu", "rf_cpu", "xgb_cuda", "cuml_cuda"]:
        t = pq.read_table(
            verify(
                base / k / "model_selection_predictions.parquet",
                models[k]["selection_predictions_sha256"],
            )
        )
        s[k] = rows(align(t, ids), "probability_attack")
    folder = root / "phase_05b"
    for k, m in read(folder / "frozen_artifacts.json")["models"].items():
        s[k] = np.load(verify(folder / k / "selection_scores.npy", m["score_sha256"]))
    folder = root / "phase_05c/verified"
    hashes = read(verify(folder / "manifest.json", receipt["phase5c_manifest_sha256"]))[
        "files"
    ]

    def array(name):
        return np.load(verify(folder / name, hashes[name]))

    require(
        np.array_equal(ids.to_numpy(zero_copy_only=False), array("ids.npy")),
        "Fusion join",
    )
    side = array("side.npy")
    for k in "ABCDE":
        s[k] = array(f"scores_{k}.npy")
    return s, side


def crosscheck(root, output, y, scores, summary, out):
    r = root / "phase_06b"
    hashes = read(r / "artifact_manifest.json")["hashes"]
    matched = pd.read_csv(output / "ranking/matched.csv")
    result = []
    for model, g in matched.groupby("model"):
        key = f"checked_metrics/curves/{model}.parquet"
        curve = pq.read_table(verify(r / key, hashes[key]), columns=["tp", "fp"])
        truth = y == 1
        distinct = np.unique(scores[model])
        bin_index = np.searchsorted(distinct, scores[model])
        tp = np.r_[
            0, np.bincount(bin_index[truth], minlength=len(distinct))[::-1].cumsum()
        ]
        fp = np.r_[
            0, np.bincount(bin_index[~truth], minlength=len(distinct))[::-1].cumsum()
        ]
        roc = float(np.trapezoid(tp / tp[-1], fp / fp[-1]))
        ap = float((np.diff(tp) * tp[1:] / (tp[1:] + fp[1:])).sum() / tp[-1])
        rank = next(p for p in summary["rankings"] if p["model"] == model)
        saved_fp = rows(curve, "fp")
        saved_tp = rows(curve, "tp")
        require(
            np.array_equal(fp, saved_fp) and np.array_equal(tp, saved_tp),
            "Archived tied curve counts differ",
        )
        require(
            abs(roc - rank["roc_auc"]) < 1e-12
            and abs(ap - rank["average_precision"]) < 1e-12,
            "Archived ranking metrics differ",
        )
        for row in g.itertuples():
            idx = np.searchsorted(fp, row.cap, side="right") - 1
            require(
                (fp[idx], tp[idx]) == (row.fp, row.tp), "Independent histogram mismatch"
            )
            j = np.flatnonzero(saved_fp <= row.cap)[-1]
            result.append(
                dict(
                    model=model,
                    budget=row.budget,
                    histogram_fp=int(fp[idx]),
                    histogram_tp=int(tp[idx]),
                    archived_fp=int(saved_fp[j]),
                    archived_tp=int(saved_tp[j]),
                    roc_auc=roc,
                    average_precision=ap,
                    archived_roc_auc=rank["roc_auc"],
                    archived_average_precision=rank["average_precision"],
                )
            )
    require(len(result) == 66, "Missing comparisons")
    csvout(out / "ranking_cross_check.csv", result)


def shifts(out, cols, train, sel, x, y, scores, jan, summary):
    stats = []
    distances = []
    for i, col in enumerate(cols):
        arrays = {
            "training_benign": train[0][train[1] == 0, i],
            "training_attack": train[0][train[1] == 1, i],
            "selection": sel[:, i],
            "feb_benign": x[y == 0, i],
            "feb_attack": x[y == 1, i],
        }
        for name, v in arrays.items():
            stats.append(dict(field=col, population=name, **distribution(v)))
        for start, end in [
            ("training_benign", "feb_benign"),
            ("selection", "feb_benign"),
            ("training_attack", "feb_attack"),
            ("training_benign", "selection"),
        ]:
            distances.append(
                dict(
                    field=col,
                    start=start,
                    end=end,
                    **distance(arrays[start], arrays[end]),
                )
            )
    csvout(out / "predictors.csv", stats)
    csvout(out / "shift.csv", distances)
    stats = []
    comparison = []
    rates = []
    for k, v in scores.items():
        a = jan[k]
        require(
            a.dtype == np.float32 and np.isfinite(a).all(), "Invalid selection scores"
        )
        b = v[y == 0]
        for name, values in [
            ("selection", a),
            ("feb_benign", b),
            ("feb_attack", v[y == 1]),
        ]:
            stats.append(dict(model=k, population=name, **distribution(values)))
        comparison.append(dict(model=k, **distance(a, b)))
        for p in summary["operating_points"]:
            if p["model"] != k:
                continue
            threshold = np.float32(p["threshold"])
            require(
                len(a) == p["selection_n"]
                and int((a >= threshold).sum()) == p["selection_fp"],
                "Selection mismatch " + k,
            )
            rates.append(
                dict(
                    model=k,
                    budget=p["budget"],
                    selection_n=len(a),
                    jan_fp=p["selection_fp"],
                    jan_fpr=p["selection_fpr"],
                    feb_fp=p["fp"],
                    feb_fpr=p["fpr"],
                    jan_equal=int((a == threshold).sum()),
                    feb_equal=int((b == threshold).sum()),
                    feb_strict=int((b > threshold).sum()),
                )
            )
    csvout(out / "scores.csv", stats)
    csvout(out / "score_shift.csv", comparison)
    csvout(out / "transfer.csv", rates)


HOUR = 3_600_000_000_000
BINS = ["1", "2", "3–9", "10–99", "100+"]
COMPONENTS = ["rf_cpu", "xgb_cuda", "lstm_l16"]


def attach_fields(d, x, cols):
    for key in [
        "duration_seconds",
        "packet_count",
        "byte_count",
        "minor_direction_packet_fraction",
        "tcp_handshake_completed",
    ]:
        d[key] = x[:, cols.index(key)]
    d["packet_bin"] = np.select(
        [
            d.packet_count == 1,
            d.packet_count == 2,
            d.packet_count < 10,
            d.packet_count < 100,
        ],
        BINS[:-1],
        default=BINS[-1],
    )
    d["hour_ns"] = block_ns(d.first_seen)
    d["unidirectional"] = d.minor_direction_packet_fraction == 0
    d["short"] = d.packet_count <= 2
    d["tcp"] = d.protocol.str.upper() == "TCP"
    d["cold"] = d.length == 1
    d["repeated_tuple"] = d.tuple_group.duplicated(keep=False)
    d["entity"] = np.where(
        d.src_ip < d.dst_ip, d.src_ip + "|" + d.dst_ip, d.dst_ip + "|" + d.src_ip
    )


def grouped(d, keys):
    outcomes = d["outcome"].to_numpy(dtype=np.int64)
    idx = pd.MultiIndex.from_frame(d[keys])
    group_ids, groups = pd.factorize(idx, sort=True)
    bins = np.bincount(4 * group_ids + outcomes, minlength=4 * len(groups)).reshape(
        -1, 4
    )
    require(int(bins.sum()) == len(d), f"Missing values in {keys}")
    index = groups.set_names(keys)
    if len(keys) == 1:
        index = index.get_level_values(0)
    t = pd.DataFrame(bins, columns=["tn", "fp", "fn", "tp"], index=index)
    t["benign"] = t["tn"] + t["fp"]
    t["attacks"] = t["fn"] + t["tp"]
    t["rows"] = t["benign"] + t["attacks"]
    t["recall"] = t["tp"] / t["attacks"]
    t["fpr"] = t["fp"] / t["benign"]
    return t


def vectors(x):
    return (
        np.ascontiguousarray(x)
        .view(np.dtype(("V", x.shape[1] * x.dtype.itemsize)))
        .ravel()
    )


def vector_audit(train, sel, x, y, fp):
    all_jan = np.union1d(vectors(train), vectors(sel))
    f = vectors(x)
    shared = np.isin(f, all_jan)
    _, idx, inverse, n = np.unique(
        f, return_index=True, return_inverse=True, return_counts=True
    )
    attack = np.bincount(inverse, weights=y)
    mixed = (attack > 0) & (attack < n)
    vfp = np.bincount(inverse, weights=fp).astype(int)
    stats = {}
    for name, v in [
        ("training", vectors(train)),
        ("selection", vectors(sel)),
        ("feb_benign", f[y == 0]),
        ("feb_attack", f[y == 1]),
        ("feb_fp", f[fp]),
    ]:
        _, cnt = np.unique(v, return_counts=True)
        stats[name] = dict(
            rows=len(v),
            distinct=len(cnt),
            rows_in_repeat=int(cnt[cnt > 1].sum()),
            max_repeat=int(cnt.max()),
        )
    result = dict(
        populations=stats,
        cross_month_rows=int(shared.sum()),
        cross_month_unique=int(shared[idx].sum()),
        cross_month_fp=int((shared & fp).sum()),
        mixed_vectors=int(mixed.sum()),
        mixed_vector_rows=int(n[mixed].sum()),
        mixed_vector_fp=int(vfp[mixed].sum()),
        top10_fp_vectors=int(np.sort(vfp)[-10:].sum()),
    )
    return shared, f, n[inverse] > 1, result


def evidence_cases(db_path, ids, d, y, family, scores, fp, fn, out):
    rank = d.loc[fp].groupby("pair").size().sort_values(ascending=False, kind="stable")
    selected = {}

    def pick(mask, reason):
        ix = np.flatnonzero(mask)
        if len(ix):
            selected.setdefault(int(ix[0]), []).append(reason)

    for p in rank.head(3).index:
        pick(fp & (d.pair == p), "first FP for a top-three endpoint pair")
    for group in BINS:
        pick(fp & (d.packet_bin == group), f"first FP for packet bin {group}")
    seen_families = set()
    for row_index in np.flatnonzero(fn):
        group = family[row_index]
        if group not in seen_families:
            selected.setdefault(int(row_index), []).append(
                f"first FN for family {group}"
            )
            seen_families.add(group)
    result = []
    with sqlite3.connect(db_path.as_uri() + "?mode=ro&immutable=1", uri=True) as db:
        db.row_factory = sqlite3.Row
        for i, reasons in selected.items():
            row = d.iloc[i]
            candidates = [
                dict(r)
                for r in db.execute(
                    "SELECT source_id,kind,start_ns,end_ns,label,family,src,sport,dst,dport "
                    "FROM annotations WHERE key=? AND start_ns<=? AND end_ns>=? ORDER BY source_id",
                    (
                        row.tuple_group,
                        int(row.last_seen) + 10**9,
                        int(row.first_seen) - 10**9,
                    ),
                )
            ]
            source = [c for c in candidates if c["kind"] == "source"]
            gt = [c for c in candidates if c["kind"] == "gt"]

            def covers(c):
                return (
                    c["start_ns"] - 10**9 <= row.first_seen
                    and c["end_ns"] + 10**9 >= row.last_seen
                )

            cv = [c for c in source if covers(c)]
            exact = False
            if len(cv) == 1:
                c = cv[0]
                exact = (
                    c["label"] == y[i]
                    and all(
                        (a["label"], a["family"]) == (c["label"], c["family"])
                        for a in source
                    )
                    and abs(c["start_ns"] - row.first_seen) <= 10**9
                    and abs(c["end_ns"] - row.last_seen) <= 10**9
                )
                if y[i]:
                    exact = (
                        exact
                        and any(covers(a) for a in gt)
                        and all(a["family"] == c["family"] for a in gt)
                    )
                else:
                    exact = exact and not gt
            result.append(
                dict(
                    row=i,
                    observation_id=ids[i].as_py(),
                    selection=reasons,
                    outcome="FP" if fp[i] else "FN",
                    family=family[i],
                    orientation=row.orientation,
                    first_ns=int(row.first_seen),
                    last_ns=int(row.last_seen),
                    tuple=row.tuple_group,
                    packet_count=int(row.packet_count),
                    valid_length=int(row.length),
                    retirement=row.export_reason,
                    scores={k: float(scores[k][i]) for k in ["A", *COMPONENTS]},
                    expected_source_candidates=int(row.source_rows),
                    expected_gt_candidates=int(row.gt_rows),
                    source_candidates=source,
                    gt_candidates=gt,
                    covering_source_ids=[c["source_id"] for c in cv],
                    rechecked_exact=bool(
                        exact
                        and len(source) == row.source_rows
                        and len(gt) == row.gt_rows
                    ),
                )
            )
    save(out / "source_cases.json", result)


def chronologies(out, populations, scores, summary):
    tables = []
    for name, d in populations.items():
        idx = pd.Index(
            np.arange(d.hour_ns.min(), d.hour_ns.max() + HOUR, HOUR), name="hour_ns"
        )
        g = d.groupby("hour_ns")
        t = g.agg(
            rows=("y", "size"),
            attacks=("y", "sum"),
            mean_packets=("packet_count", "mean"),
            median_duration=("duration_seconds", "median"),
            one_direction=("unidirectional", "mean"),
            tcp_share=("tcp", "mean"),
            short_share=("short", "mean"),
            cold_share=("cold", "mean"),
        ).reindex(idx)
        t[["rows", "attacks"]] = t[["rows", "attacks"]].fillna(0).astype("int64")
        t["population"] = name
        t["utc"] = pd.to_datetime(t.index, unit="ns", utc=True)
        tables.append(t)
    pd.concat(tables).to_csv(out / "traffic_utc_hours.csv")
    d = populations["february_all"]
    idx = pd.Index(
        np.arange(d.hour_ns.min(), d.hour_ns.max() + HOUR, HOUR), name="hour_ns"
    )
    tables = []
    for point in summary["operating_points"]:
        k = point["model"]
        if point["budget"] != 0.001:
            continue
        hit = np.greater_equal(scores[k], np.float32(point["threshold"]))
        outcomes = 2 * d["y"].to_numpy(dtype=np.int64) + hit
        table = grouped(d.assign(outcome=outcomes), ["hour_ns"])
        require(
            all(int(table[c].sum()) == point[c] for c in ("tp", "fp", "tn", "fn")),
            "Block counts differ for " + k,
        )
        t = table.reindex(idx)
        numeric = ["rows", "attacks", "tp", "fp", "benign", "fn", "tn"]
        t[numeric] = t[numeric].fillna(0).astype("int64")
        t["utc"] = pd.to_datetime(t.index, unit="ns", utc=True)
        t["model"] = k
        tables.append(t)
    pd.concat(tables).to_csv(out / "frozen_utc_hours.csv")


def dependence(d, vector, hit, prev):
    target = d.y.to_numpy()
    fp = int(np.count_nonzero(hit[target == 0]))
    start = d.first_seen.to_numpy()

    def pairs(i, j):
        benign = (target[i] == 0) & (target[j] == 0)
        current, prior = hit[i[benign]], hit[j[benign]]
        transitions = np.bincount(2 * prior.astype(np.int8) + current, minlength=4)
        quiet_quiet, quiet_alert, alert_quiet, alert_alert = map(int, transitions)
        require(
            alert_alert + alert_quiet <= fp and alert_alert + quiet_alert <= fp,
            "Invalid benign transition counts",
        )
        return dict(
            pairs=len(i),
            same_class=int(np.count_nonzero(target[i] == target[j])),
            same_decision=int(np.count_nonzero(hit[i] == hit[j])),
            same_vector=int(np.count_nonzero(vector[i] == vector[j])),
            both_benign=len(current),
            prior_quiet_current_quiet=quiet_quiet,
            prior_quiet_current_alert=quiet_alert,
            prior_alert_current_quiet=alert_quiet,
            prior_alert_current_alert=alert_alert,
            previous_first_time_later=int(np.count_nonzero(start[j] > start[i])),
        )

    i = np.flatnonzero(prev >= 0)
    return dict(
        receipt_lag1=pairs(np.arange(1, len(d)), np.arange(len(d) - 1)),
        pair_lag1=pairs(i, prev[i]),
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    root = args.root
    output = args.out or root / "phase_06c"
    final = output / "audit"
    out = output / "audit.partial"
    require(not final.exists(), "Audit output exists")
    out.mkdir()
    ids, y, family, scores, summary, m, receipt = population(root)
    primary = next(
        p
        for p in summary["operating_points"]
        if p["model"] == "A" and p["budget"] == 0.001
    )
    threshold = np.float32(primary["threshold"])
    # Derive the four regions directly from the two source arrays.
    tp = (y == 1) & (scores["A"] >= threshold)
    fp = (y == 0) & (scores["A"] >= threshold)
    fn = (y == 1) & (scores["A"] < threshold)
    tn = (y == 0) & (scores["A"] < threshold)
    totals = tuple(int(np.count_nonzero(mask)) for mask in (tp, fp, fn, tn))
    require(
        totals == tuple(primary[k] for k in ("tp", "fp", "fn", "tn")),
        f"Primary decisions differ: {totals}",
    )
    hit = scores["A"] >= threshold
    outcome = (2 * y + hit).astype(np.int8)
    require(
        np.bincount(outcome, minlength=4).tolist()
        == [primary[k] for k in ("tn", "fp", "fn", "tp")],
        "Outcome encoding differs",
    )
    crosscheck(root, output, y, scores, summary, out)
    base = root / "phase_06a"

    def ap(key):
        return verify(base / key, m["artifact_sha256"][key])

    def ep(key):
        return verify(base / "evaluation" / key, m["evaluation_hashes"][key])

    cols = m["ordered_features"]
    ft = pq.read_table(ep("features.parquet"))
    require(ft["observation_id"].combine_chunks().equals(ids), "Features IDs differ")
    x = matrix(ft, cols)
    del ft
    d = metadata(
        ap("native/provenance.parquet"), ap("native/alignment_evidence.parquet"), ids
    )
    d["y"] = y
    d["outcome"] = outcome
    d["fp"] = fp.astype(np.int8)
    d["family"] = np.where(y == 1, family, "Benign")
    w = pq.read_table(ep("windows.parquet"))
    require(
        w["observation_id"].combine_chunks().equals(ids)
        and np.array_equal(rows(w, "ingest_ordinal"), d.ingest_ordinal)
        and np.array_equal(rows(w, "l1"), np.arange(len(d))),
        "Window IDs/ordinals differ",
    )
    win = dense(w, "l16")
    d["length"] = rows(w, "valid")
    require(np.array_equal(dense(w, "mask"), win >= 0), "Invalid masks")
    prev = check_history(d.pair.to_numpy(), win, d.length.to_numpy())
    del w
    for key in ["phase_04d/frozen_models.json", "phase_05b/frozen_artifacts.json"]:
        verify(root / key, m["prior_manifests"][key])
    matrix_path = root / "phase_04c/prefix31-f1-matrices-v1/matrix_manifest.json"
    matrices = read(
        verify(
            matrix_path,
            read(root / "phase_04d/frozen_models.json")["matrix_manifest_sha256"],
        )
    )
    verify(
        root / "phase_04c/prefix31-isolated-v1/partition_report.json",
        matrices["source_partition_report_sha256"],
    )
    pins = {}
    tids, train, td = january(root, "training", cols, pins)
    jids, sel, jd = january(root, "model_selection", cols, pins)
    jan, side = saved_selection(root, receipt, jids, pins)
    shifts(out, cols, (train, td.y.to_numpy()), sel, x, y, scores, jan, summary)
    pins["selection_score_sides"] = {
        str(i): int((side == i).sum()) for i in np.unique(side)
    }
    shared, f, repeated, vs = vector_audit(train, sel, x, y, fp)
    d["january_vector_overlap"] = shared
    d["repeated_vector"] = repeated
    d["january_tuple_overlap"] = d.tuple_group.isin(
        pd.concat([td.tuple_group, jd.tuple_group])
    )
    feb_audit = read(ap("evaluation/evaluation_audit.json"))
    all_refs = []
    for folder, ids_ in [
        (base / "native", ids),
        (root / "phase_04c/prefix31-isolated-v1", pa.concat_arrays([jids, tids])),
    ]:
        ev = align(pq.read_table(folder / "alignment_evidence.parquet"), ids_)
        all_refs.append(
            set(pc.list_flatten(ev["source_rows"]).to_pylist())
            | set(pc.list_flatten(ev["gt_rows"]).to_pylist())
        )
    observed = dict(
        exact_feature_vector_rows=int(shared.sum()),
        bare_connection_key_rows=int(d.january_tuple_overlap.sum()),
        shared_annotation_references=len(all_refs[0] & all_refs[1]),
    )
    for frame, xmat in [(d, x), (td, train), (jd, sel)]:
        attach_fields(frame, xmat, cols)
    require(
        sum(observed[k] != feb_audit["overlap_counts"][k] for k in observed) == 0,
        "January overlap counts differ",
    )
    family_counts = grouped(d, ["family"])
    reference_families = pd.read_csv(
        root / "phase_06b/checked_metrics/family_recall.csv"
    )
    reference_families = reference_families[
        (reference_families.model == "A") & (reference_families.budget == 0.001)
    ].set_index("family")
    require(
        all(
            int(family_counts.loc[k, "fn"]) == int(n)
            for k, n in reference_families.missed.items()
        ),
        "Family miss counts differ",
    )
    fp = outcome == 1
    fn = outcome == 2
    evidence_cases(
        ap("annotation_index/february_annotations.sqlite"),
        ids,
        d,
        y,
        family,
        scores,
        fp,
        fn,
        out,
    )
    d["january_entity_overlap"] = d.entity.isin(pd.concat([td.entity, jd.entity]))
    identities = d.drop_duplicates("pair").set_index("pair")[
        ["parent", "engine_instance_id", "entity"]
    ]
    bypair = (
        grouped(d, ["pair"])
        .join(identities)
        .sort_values("fp", ascending=False, kind="stable")
    )
    require(
        all(int(bypair[k].sum()) == primary[k] for k in ("tp", "fp", "tn", "fn")),
        "Endpoint counts differ",
    )
    bypair.to_csv(out / "endpoint_pairs.csv")
    for col in ["tuple_group", "source", "gt"]:
        subset = d if col != "gt" else d[d["gt"] != ""]
        grouped(subset, [col]).to_parquet(out / f"{col}_groups.parquet")
    grouped(d, ["pair", "family"]).to_csv(out / "endpoint_families.csv")
    grouped(d, ["protocol", "packet_bin"]).to_csv(out / "protocol_packet_bins.csv")
    grouped(d, ["file", "family"]).to_csv(out / "source_file_families.csv")
    t = []
    for k in COMPONENTS:
        point = next(
            p
            for p in summary["operating_points"]
            if p["model"] == k and p["budget"] == 0.001
        )
        d[k] = scores[k] >= np.float32(point["threshold"])
    d["constituent_count"] = d[COMPONENTS].sum(axis=1)
    d["constituent_pattern"] = (
        d[COMPONENTS[0]].astype(int) * 4
        + d[COMPONENTS[1]].astype(int) * 2
        + d[COMPONENTS[2]].astype(int)
    )
    for col in [
        "protocol",
        "packet_bin",
        "unidirectional",
        "export_reason",
        "length",
        "cold",
        "orientation",
        "source_rows",
        "gt_rows",
        "file",
        "family",
        "constituent_count",
        "constituent_pattern",
        "january_vector_overlap",
        "repeated_tuple",
        "repeated_vector",
        "source_rows_reuse",
        "gt_rows_reuse",
        "january_tuple_overlap",
        "january_entity_overlap",
        "tcp_handshake_completed",
    ]:
        g = grouped(d, [col]).reset_index().rename(columns={col: "group"})
        g["dimension"] = col
        t.append(g)
    pd.concat(t).to_csv(out / "strata.csv", index=False)
    keys = ["protocol", "packet_bin"]
    feb = (
        d[d.y == 0]
        .groupby(keys)
        .fp.agg(["size", "sum"])
        .rename(columns={"size": "feb_rows", "sum": "feb_fp"})
    )
    a = next(
        p
        for p in summary["operating_points"]
        if p["model"] == "A" and p["budget"] == 0.001
    )
    jan = (
        jd.assign(fp=jan["A"] >= np.float32(a["threshold"]))
        .groupby(keys)
        .fp.agg(["size", "sum"])
        .rename(columns={"size": "jan_rows", "sum": "jan_fp"})
    )
    composition = jan.join(feb, how="outer").fillna(0).astype("int64")
    composition["jan_fpr"] = composition.jan_fp / composition.jan_rows
    composition["feb_fpr"] = composition.feb_fp / composition.feb_rows
    composition.to_csv(out / "primary_traffic_strata.csv")
    tables = []
    lengths = []
    for k, part in [
        ("January train benign", td[td.y == 0]),
        ("January selection", jd),
        ("February benign", d[d.y == 0]),
        ("January train attack", td[td.y == 1]),
        ("February attack", d[d.y == 1]),
    ]:
        t = (
            part.groupby(["protocol", "packet_bin", "export_reason"], observed=True)
            .size()
            .rename("rows")
            .reset_index()
        )
        t["population"] = k
        tables.append(t)
        a = part.groupby("length").size().rename("rows").reset_index()
        a["population"] = k
        lengths.append(a)
    pd.concat(tables).to_csv(out / "flow_populations.csv", index=False)
    pd.concat(lengths).to_csv(out / "lengths.csv", index=False)
    chronologies(
        out,
        {
            "january_train_benign": td[td.y == 0],
            "january_selection": jd,
            "february_benign": d[d.y == 0],
            "february_all": d,
        },
        scores,
        summary,
    )
    save(
        out / "audit.json",
        dict(
            primary={k: primary[k] for k in ("tp", "fp", "tn", "fn", "recall", "fpr")},
            authorized_overlap=observed,
            phase6a_reference_overlap=feb_audit["overlap_counts"],
            vector=vs,
            history=dict(
                full_rows=len(d),
                cold=int(d.cold.sum()),
                short=int((d.length < 16).sum()),
                prior_eligible_attack_for_benign=int(
                    ((prev >= 0) & (y == 0) & (y[np.maximum(prev, 0)] == 1)).sum()
                ),
                cross_chunk_flows=feb_audit["unique_cross_chunk_flows"],
                scope_count=d[["parent", "engine_instance_id"]]
                .drop_duplicates()
                .shape[0],
                last_seen_decrease=int((np.diff(d.last_seen) < 0).sum()),
                first_seen_decrease=int((np.diff(d.first_seen) < 0).sum()),
            ),
            n_pairs=len(bypair),
            fp_pairs=int((bypair.fp > 0).sum()),
            top3_fp=int(bypair.fp.head(3).sum()),
            top10_fp=int(bypair.fp.head(10).sum()),
            matched_curve_checks=66,
            ordered_features=cols,
            january_inputs=pins,
            exact_gate=dict(
                eligible=len(d), excluded=feb_audit["unassigned_excluded_observations"]
            ),
            dependence=dependence(d, f, hit, prev),
        ),
    )
    out.rename(final)


if __name__ == "__main__":
    main()
