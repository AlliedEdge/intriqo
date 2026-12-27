"""Consumed February score and feature analysis. No model or decision fitting."""

from pathlib import Path
import csv
import hashlib
import json

import numpy as np
import pyarrow.parquet as pq

RECEIPT = "dde534f77d69fddc6e8d33826558693c9f22770a8a0772fd890acd1167fe9f04"
ROOT = Path("/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived")
PAIRS = [
    ("A", "rf_cpu"),
    ("A", "xgb_cuda"),
    ("A", "C"),
    ("A", "D"),
    ("lstm_l16", "lstm_l1"),
    ("A", "B"),
    ("B", "E"),
]
BUDGETS = [1, 5, 10, 50, 100]
Q = (0, 0.01, 0.1, 0.25, 0.5, 0.75, 0.9, 0.95, 0.99, 0.995, 0.999, 0.9995, 0.9999, 1)


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def verify(path, expected):
    if sha(path) != expected:
        raise ValueError(f"Input digest mismatch {path}")
    return path


def read(p):
    return json.loads(p.read_text())


def save(path, obj):
    with path.open("x") as f:
        json.dump(obj, f, indent=2, allow_nan=False, sort_keys=True)


def csvout(path, rows):
    with path.open("x", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def population(root):
    out = root / "phase_06b"
    hashes = read(out / "artifact_manifest.json")["hashes"]
    receipt = read(verify(out / "consumption.json", RECEIPT))
    add = read(
        verify(out / "consumption_addendum.json", hashes["consumption_addendum.json"])
    )
    if (
        add["consumption_sha256"] != RECEIPT
        or add["authoritative_metrics"] != "checked_metrics"
        or add["scoring_passes"] != 1
    ):
        raise ValueError("Incorrect evaluation status")
    for name, h in hashes.items():
        if name.startswith("checked_metrics/") and "/curves/" not in name:
            verify(out / name, h)
    summary = read(
        verify(out / "checked_metrics/summary.json", add["verified_summary_sha256"])
    )
    predictions = read(
        verify(
            out / "predictions_manifest.json", receipt["predictions_manifest_sha256"]
        )
    )
    verify(out / "started.json", predictions["started_sha256"])
    corpus = root / "phase_06a"
    m = read(
        verify(corpus / "evaluation_manifest.json", receipt["phase6a_manifest_sha256"])
    )
    y = pq.read_table(
        verify(
            corpus / "evaluation/labels.parquet",
            m["evaluation_hashes"]["labels.parquet"],
        )
    )
    ids = y["observation_id"].combine_chunks()
    scores = {k: np.empty(len(ids), "f") for k in predictions["models"]}
    cursor = 0
    for shard in predictions["shards"]:
        table = pq.read_table(verify(out / shard["file"], shard["sha256"]))
        end = shard["end"]
        if shard["start"] != cursor or not table[
            "observation_id"
        ].combine_chunks().equals(ids.slice(cursor, end - cursor)):
            raise ValueError("Saved score IDs changed")
        for key in scores:
            v = table[key].to_numpy()
            if v.dtype != np.float32 or not np.isfinite(v).all():
                raise ValueError("Invalid saved scores")
            scores[key][cursor:end] = v
        cursor = end
    target = y["binary_target"].to_numpy()
    if cursor != 965892 or np.bincount(target).tolist() != [913965, 51927]:
        raise ValueError("Evaluation support differs")
    for point in summary["operating_points"]:
        decision = scores[point["model"]] >= np.float32(point["threshold"])
        tn, fp, fn, tp = np.bincount(2 * target + decision, minlength=4)
        if (tn, fp, fn, tp) != tuple(point[k] for k in ("tn", "fp", "fn", "tp")):
            raise ValueError("Frozen counts differ")
    return ids, target, y["attack_family"].to_numpy(), scores, summary, m, receipt


def grouped_prefix(y, score, limits):
    """Apply each integer budget to a complete descending prefix of tied groups."""
    y = np.asarray(y)
    score = np.asarray(score)
    if y.ndim != 1 or score.shape != y.shape or not np.isfinite(score).all():
        raise ValueError("invalid paired inputs")
    if not np.isin(y, [0, 1]).all() or len(np.unique(y)) != 2:
        raise ValueError("both classes required")
    distinct, bins = np.unique(score, return_inverse=True)
    positive = y == 1
    tp = np.r_[0, np.bincount(bins[positive], minlength=len(distinct))[::-1].cumsum()]
    fp = np.r_[0, np.bincount(bins[~positive], minlength=len(distinct))[::-1].cumsum()]
    for limit in limits:
        if not 0 <= limit <= fp[-1]:
            raise ValueError("invalid budget")
        i = int(np.searchsorted(fp, limit, side="right")) - 1
        hits = bins >= len(distinct) - i
        yield hits, dict(
            fp=int(fp[i]),
            tp=int(tp[i]),
            unused=int(limit - fp[i]),
            next_group_benign=int(fp[i + 1] - fp[i]) if i + 1 < len(fp) else None,
            recall=float(tp[i] / tp[-1]),
            fpr=float(fp[i] / fp[-1]),
        )


def matched(y, scores, out):
    caps = {f"{b/100:g}%": int((y == 0).sum()) * b // 10000 for b in BUDGETS}
    caps["A_observed"] = 24167
    masks = {}
    rows = []
    pairs = []
    for k, score in scores.items():
        for (name, limit), (hit, entry) in zip(
            caps.items(), grouped_prefix(y, score, caps.values()), strict=True
        ):
            masks[k, name] = hit
            rows.append(dict(model=k, budget=name, cap=limit, **entry))
    for left, right in PAIRS:
        for name in caps:
            a, b = masks[left, name], masks[right, name]
            cells = np.bincount(4 * y.astype("i8") + 2 * a + b, minlength=8).tolist()
            pairs.append(
                dict(
                    left=left,
                    right=right,
                    budget=name,
                    extra_detections=cells[6],
                    extra_misses=cells[5],
                    extra_fp=cells[2],
                    avoided_fp=cells[1],
                    net_tp=cells[6] - cells[5],
                    net_fp=cells[2] - cells[1],
                    disagreements=sum(cells[i] for i in (1, 2, 5, 6)),
                )
            )
    csvout(out / "matched.csv", rows)
    csvout(out / "matched_pairs.csv", pairs)


def distribution(x):
    u, c = np.unique(x, return_counts=True)
    return dict(
        n=len(x),
        missing=int(np.isnan(x).sum()),
        nonfinite=int((~np.isfinite(x)).sum()),
        negative=int((x < 0).sum()),
        distinct=len(u),
        tied_rows=int(c[c > 1].sum()),
        max_tie=int(c.max()),
        zeros=int((x == 0).sum()),
        ones=int((x == 1).sum()),
        mean=float(x.mean(dtype="d")),
        **{f"p{100*q:g}": float(z) for q, z in zip(Q, np.quantile(x, Q))},
    )


def distance(jan, feb):
    """Exact two-sample CDF distances including tied masses, no row-wise p-values."""
    a, b = np.sort(jan), np.sort(feb)
    union = np.union1d(a, b).astype("d")
    diff = np.abs(
        np.searchsorted(a, union, "right") / len(a)
        - np.searchsorted(b, union, "right") / len(b)
    )
    return dict(
        ks=float(diff.max()),
        wasserstein=float(diff[:-1] @ np.diff(union)),
        above_january_max=int((b > a[-1]).sum()),
        below_january_min=int((b < a[0]).sum()),
    )


def block_ns(first_ns):
    return (first_ns // 3600000000000) * 3600000000000


def main():
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    output = args.out or args.root / "phase_06c"
    folder = output / "ranking"
    tmp = output / "ranking.partial"
    if folder.exists():
        raise FileExistsError(folder)
    tmp.mkdir()
    ids, y, _, scores, summary, m, receipt = population(args.root)
    matched(y, scores, tmp)
    save(
        tmp / "integrity.json",
        dict(
            consumption_sha256=RECEIPT,
            addendum_sha256=sha(args.root / "phase_06b/consumption_addendum.json"),
            summary_sha256=sha(args.root / "phase_06b/checked_metrics/summary.json"),
            phase_6b_artifact_manifest_sha256=sha(
                args.root / "phase_06b/artifact_manifest.json"
            ),
            prediction_manifest_sha256=receipt["predictions_manifest_sha256"],
            design_sha256=sha(output / "design.json"),
            rows=len(ids),
            frozen_decision_points=len(summary["operating_points"]),
            acquisition=m["acquisition"],
        ),
    )
    tmp.rename(folder)


if __name__ == "__main__":
    main()
