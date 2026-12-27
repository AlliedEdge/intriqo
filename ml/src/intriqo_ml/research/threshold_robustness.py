"""Offline threshold policy evaluation over registered native score/label bundles."""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import re
import tempfile

import numpy as np
import pyarrow as pa
import pyarrow.parquet as pq

from . import benchmark_operating as operating
from .dataset_qualification import stream_digest
from .temporal_sequences import F1_NO_IAT

BUDGETS = (1, 5, 10, 50, 100)  # units of 1/10,000
DENOMINATOR = 10_000
FEB_RECEIPT = "dde534f77d69fddc6e8d33826558693c9f22770a8a0772fd890acd1167fe9f04"
MIN_SLOTS = 10
MIN_CAL_SITES = 2
MIN_C_ACQUISITIONS = 3
MIN_FINAL_SITES = 2
MIN_INTERVAL_SITES = 8
BOOTSTRAPS = 2_000
SEED = 6042026
MODELS = ("A", "rf_cpu")
COMPONENTS = ("rf_cpu", "xgb_cuda", "lstm_l16")
ROLES = ("development", "calibration", "final")
NATIVE_FILES = {
    "phase_04d/frozen_models.json",
    "phase_04d/rf_cpu/model.joblib",
    "phase_04d/xgb_cuda/model.ubj",
    "phase_05b/frozen_artifacts.json",
    "phase_05b/lstm_l1/final.pt",
    "phase_05b/lstm_l16/final.pt",
    "phase_05b/lstm_l1/normalisation.npz",
    "phase_05b/lstm_l16/normalisation.npz",
    "phase_05c/verified/manifest.json",
    "phase_05c/verified/ensemble.json",
    "phase_05c/verified/reference_l16.npy",
    "phase_05c/verified/reference_rf.npy",
    "phase_05c/verified/reference_xgb.npy",
}
ADMISSION_CHECKS = (
    "network_independence",
    "source_integrity",
    "label_provenance",
    "role_isolation",
    "capture_method_parity",
    "native_receipt_parity",
    "label_independent_history",
    "access_history_reviewed",
)
RESERVED = {"phase_06a", "phase_06b", "phase_06c", "unsw-nb15", "genis"}
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
IDENTIFIER = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,159}\Z")

LEDGER = pa.schema(
    [
        ("observation_id", pa.string()),
        ("fingerprint", pa.string()),
        ("annotation_group", pa.string()),
    ]
)
SCORES = pa.schema(
    [
        ("observation_id", pa.string()),
        *((name, pa.float32()) for name in (*COMPONENTS, "A")),
    ]
)
LABELS = pa.schema(
    [
        ("observation_id", pa.string()),
        ("target", pa.int8()),
        ("episode_id", pa.string()),
    ]
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    return stream_digest(path, "sha256")


def verify(path, expected):
    require(
        isinstance(expected, str)
        and DIGEST.fullmatch(expected)
        and digest(path) == expected,
        f"SHA-256 mismatch: {path}",
    )
    return path


def read_json(path, expected):
    return json.loads(verify(path, expected).read_text())


def local_file(root, name, *, population=False):
    path = Path(name)
    root = root.resolve()
    resolved = (root / path).resolve()
    require(
        not path.is_absolute() and ".." not in path.parts and root in resolved.parents,
        f"Manifest path outside its root: {name}",
    )
    if population:
        require(
            not (set(part.lower() for part in resolved.parts) & RESERVED),
            f"Reserved population path: {name}",
        )
    return resolved


def reference(root, ref, *, population=False):
    return verify(local_file(root, ref["file"], population=population), ref["sha256"])


def publish(path, value):
    """Publish complete read-only JSON once, including when two readers race."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as stream:
        temp = Path(stream.name)
        try:
            json.dump(value, stream, indent=2, sort_keys=True, allow_nan=False)
            stream.write("\n")
            stream.flush()
            os.fchmod(stream.fileno(), 0o444)
            os.fsync(stream.fileno())
            os.link(temp, path)
            directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        finally:
            temp.unlink()


def valid_id(value):
    return (
        isinstance(value, str)
        and IDENTIFIER.fullmatch(value)
        and not any(
            word in value.lower()
            for word in ("unsw", "genis", "february", "january-diagnostic")
        )
    )


def table(path, schema):
    data = pq.read_table(path)
    require(data.schema.equals(schema), f"Unexpected Parquet schema: {path}")
    return data


def policy_spec():
    return dict(
        version=1,
        budgets_per_10000=list(BUDGETS),
        minimum_calibration_slots=MIN_SLOTS,
        minimum_calibration_sites=MIN_CAL_SITES,
        minimum_C_acquisitions=MIN_C_ACQUISITIONS,
        minimum_final_sites=MIN_FINAL_SITES,
        minimum_bootstrap_sites=MIN_INTERVAL_SITES,
        bootstrap_replicates=BOOTSTRAPS,
        bootstrap_seed=SEED,
        decision="float32 score >= finite exact float32 cutoff",
        primary="A",
        reference="rf_cpu",
        ordered_features=list(F1_NO_IAT),
        methods=["original", "pooled_benign", "maximum_acquisition"],
    )


def implementation():
    return {
        "threshold_robustness.py": digest(Path(__file__)),
        "benchmark_operating.py": digest(Path(operating.__file__)),
        "unsw_benign_threshold.py": digest(
            Path(__file__).with_name("unsw_benign_threshold.py")
        ),
        "numpy": np.__version__,
        "pyarrow": pa.__version__,
    }


def verify_lock(path, expected, artifacts, mode):
    lock = read_json(path, expected)
    require(
        lock["version"] == 1 and lock["mode"] == mode and lock["spec"] == policy_spec(),
        "Artifact lock contract mismatch",
    )
    required = NATIVE_FILES if mode == "independent" else {"fixture-model.json"}
    require(required <= lock["files"].keys(), "Incomplete model artifact lock")
    for name, sha in lock["files"].items():
        verify(local_file(artifacts, name), sha)
    require(set(lock["original"]) == set(MODELS), "Unexpected original model roster")
    for points in lock["original"].values():
        require(
            set(points) == {"10", "50", "100"}, "Expected original three budgets only"
        )
        for value in points.values():
            require(
                type(value) in (int, float)
                and np.isfinite(value)
                and float(np.float32(value)) == value,
                "Original threshold is not exact float32",
            )
    if mode == "independent":
        historical = read_json(artifacts / "phase_06b/consumption.json", FEB_RECEIPT)
        old = read_json(
            artifacts / "phase_06a/evaluation_manifest.json",
            historical["phase6a_manifest_sha256"],
        )
        for name in (
            "phase_04d/frozen_models.json",
            "phase_05b/frozen_artifacts.json",
            "phase_05c/verified/manifest.json",
        ):
            require(
                lock["files"][name] == old["prior_manifests"][name],
                "Model lock differs from historical freeze",
            )
        ensemble = read_json(
            artifacts / "phase_05c/verified/manifest.json",
            historical["phase5c_manifest_sha256"],
        )
        for name in (
            "ensemble.json",
            "reference_l16.npy",
            "reference_rf.npy",
            "reference_xgb.npy",
        ):
            require(
                lock["files"]["phase_05c/verified/" + name] == ensemble["files"][name],
                "Ensemble lock differs from freeze",
            )
        cfg = read_json(
            artifacts / "phase_05c/verified/ensemble.json",
            ensemble["files"]["ensemble.json"],
        )
        for name in NATIVE_FILES.intersection(cfg["artifacts"]):
            require(
                lock["files"][name] == cfg["artifacts"][name],
                "Model weights or transform differs from freeze",
            )
        for model, points in [
            ("A", old["ensemble"]["thresholds"]["A"]),
            ("rf_cpu", old["constituents"]["rf_cpu"]["thresholds"]),
        ]:
            historical_points = {
                str(i): points[k]["threshold"]
                for i, k in ((10, "0.001"), (50, "0.005"), (100, "0.01"))
            }
            require(
                lock["original"][model] == historical_points,
                "Original cutoffs differ from freeze",
            )
    return lock


def assert_disjoint(registry, values, group, role_scoped=False):
    for value in values:
        require(value not in (None, ""), "Empty population identity")
        prior = registry.setdefault(value, group)
        # Group-local repetitions are expected for lineage and annotation IDs.
        require(
            prior == group or (role_scoped and prior[0] == group[0]),
            f"Shared population identity: {value} ({prior} and {group})",
        )


def verify_plan(path, expected, model_sha):
    plan = read_json(path, expected)
    mode = plan["mode"]
    require(
        plan["version"] == 1
        and mode in {"synthetic", "independent"}
        and plan["model_sha256"] == model_sha
        and plan["spec"] == policy_spec(),
        "Plan contract mismatch",
    )
    scorer = plan["scoring"]
    require(
        scorer["batch_size"] == 512
        and scorer["ordered_features"] == list(F1_NO_IAT)
        and all(
            isinstance(scorer[k], str) and DIGEST.fullmatch(scorer[k])
            for k in ("scorer_sha256", "engine_sha256")
        ),
        "Native scoring contract is missing",
    )
    groups = plan["groups"]
    require(
        {g["role"] for g in groups} == set(ROLES), "All three population roles required"
    )
    require(
        len({g["site"] for g in groups if g["role"] == "final"}) >= MIN_FINAL_SITES,
        "Final evaluation requires at least two independent sites",
    )
    seen_acq, seen_sources, seen_sites, seen_lineage = set(), set(), {}, {}
    seen_ids, seen_fingerprints, seen_annotations, seen_ledgers = {}, {}, {}, set()
    seen_intervals = {}
    for g in groups:
        role, aid, site = g["role"], g["acquisition"], g["site"]
        key = (role, aid)
        require(
            valid_id(aid)
            and valid_id(site)
            and valid_id(g["dataset"])
            and aid not in seen_acq,
            "Duplicate, reserved or invalid acquisition",
        )
        seen_acq.add(aid)
        assert_disjoint(seen_sites, [site], key, role_scoped=True)
        start, stop = g["capture_interval_utc_ns"]
        require(
            type(start) is int and type(stop) is int and 0 <= start < stop,
            "Invalid capture interval",
        )
        prior_intervals = seen_intervals.setdefault(site, [])
        require(
            all(stop <= first or start >= last for first, last in prior_intervals),
            f"Overlapping capture intervals at {site}",
        )
        prior_intervals.append((start, stop))
        lineage = g["lineage"]
        sources = g["source_sha256"]
        require(
            isinstance(lineage, list)
            and lineage
            and all(valid_id(v) for v in lineage)
            and isinstance(sources, list)
            and sources
            and all(isinstance(v, str) and DIGEST.fullmatch(v) for v in sources)
            and len(set(sources)) == len(sources)
            and not (seen_sources & set(sources)),
            f"Missing or reused source lineage: {aid}",
        )
        seen_sources.update(sources)
        assert_disjoint(seen_lineage, lineage, (role, site))
        evidence = json.loads(
            reference(path.parent, g["admission"], population=True).read_text()
        )
        require(
            evidence["status"]
            == ("SYNTHETIC" if mode == "synthetic" else "ADMITTED_INDEPENDENT")
            and evidence["acquisition"] == aid
            and evidence["site"] == site
            and evidence["capture_interval_utc_ns"] == g["capture_interval_utc_ns"]
            and evidence["role"] == role
            and evidence["dataset"] == g["dataset"]
            and evidence["lineage"] == lineage
            and evidence["source_sha256"] == sources
            and evidence["ledger_sha256"] == g["ledger"]["sha256"]
            and evidence["feature_names"] == list(F1_NO_IAT)
            and evidence["engine_sha256"] == scorer["engine_sha256"]
            and all(evidence["checks"].get(k) is True for k in ADMISSION_CHECKS)
            and isinstance(evidence["reviewer"], str)
            and bool(evidence["reviewer"].strip()),
            f"Unqualified acquisition: {aid}",
        )
        require(g["ledger"]["sha256"] not in seen_ledgers, "Ledger reused")
        seen_ledgers.add(g["ledger"]["sha256"])
        ledger = pq.ParquetFile(reference(path.parent, g["ledger"], population=True))
        require(
            ledger.schema_arrow.equals(LEDGER)
            and ledger.metadata.num_rows == g["rows"]
            and type(g["rows"]) is int
            and g["rows"] > 0,
            f"Invalid identity ledger: {aid}",
        )
        for batch in ledger.iter_batches(batch_size=65_536):
            ids, fp, annotations = (c.to_pylist() for c in batch.columns)
            require(
                all(isinstance(v, str) and v and v not in seen_ids for v in ids)
                and len(set(ids)) == len(ids),
                f"Duplicate observation ID: {aid}",
            )
            require(
                all(isinstance(v, str) and DIGEST.fullmatch(v) for v in fp),
                f"Invalid canonical observation fingerprint: {aid}",
            )
            assert_disjoint(seen_ids, ids, key)
            assert_disjoint(seen_fingerprints, fp, key)
            assert_disjoint(seen_annotations, annotations, (role, site))
    return plan


@dataclass(frozen=True)
class Acquisition:
    id: str
    site: str
    scores: dict[str, np.ndarray]
    target: np.ndarray
    episode_ids: np.ndarray
    episodes: tuple[str, ...]


def score_manifest(path, expected, plan, plan_sha, role):
    bundle = read_json(path, expected)
    items = bundle["acquisitions"]
    groups = [g for g in plan["groups"] if g["role"] == role]
    require(
        bundle["version"] == 1
        and bundle["mode"] == plan["mode"]
        and bundle["role"] == role
        and bundle["scoring"] == plan["scoring"]
        and bundle["plan_sha256"] == plan_sha
        and bundle["model_sha256"] == plan["model_sha256"]
        and len(items) == len(groups)
        and {e["acquisition"] for e in items} == {g["acquisition"] for g in groups},
        f"Invalid score manifest for {role}",
    )
    return {e["acquisition"]: e for e in items}


def load_acquisitions(path, entries, plan_path, plan, role):
    result = []
    episode_owners = set()
    for group in sorted(plan["groups"], key=lambda g: g["acquisition"]):
        if group["role"] != role:
            continue
        aid = group["acquisition"]
        e = entries[aid]
        require(
            e["ledger_sha256"] == group["ledger"]["sha256"],
            f"Wrong score population: {aid}",
        )
        ledger = reference(plan_path.parent, group["ledger"], population=True)
        ids = pq.read_table(ledger, columns=["observation_id"])[0].combine_chunks()
        s = table(reference(path.parent, e["scores"], population=True), SCORES)
        label = table(reference(path.parent, e["labels"], population=True), LABELS)
        require(
            all(t["observation_id"].combine_chunks().equals(ids) for t in (s, label)),
            f"Scores and labels must exactly follow the registered receipt order: {aid}",
        )
        values = {k: s[k].to_numpy() for k in (*COMPONENTS, "A")}
        require(
            all(
                np.isfinite(v).all() and ((v >= 0) & (v <= 1)).all()
                for v in values.values()
            ),
            f"Invalid frozen scores: {aid}",
        )
        expected_A = (
            np.stack([values[k] for k in COMPONENTS])
            .mean(0, dtype=np.float64)
            .astype(np.float32)
        )
        require(
            np.array_equal(values["A"], expected_A), f"Primary fusion mismatch: {aid}"
        )
        require(not label["target"].null_count, f"Missing binary target: {aid}")
        y = label["target"].to_numpy()
        require(
            np.isin(y, (0, 1)).all() and (role != "calibration" or not np.any(y)),
            f"Calibration requires explicit benign targets: {aid}",
        )
        episode = label["episode_id"].to_numpy()
        eps = e["episodes"]
        require(
            isinstance(eps, list) and all(valid_id(v) for v in eps),
            f"Invalid episode manifest: {aid}",
        )
        eps_set = set(eps)
        require(
            len(eps) == len(eps_set)
            and not (eps_set & episode_owners)
            and (role != "calibration" or not eps)
            and all(
                v is None or (t == 1 and v in eps_set)
                for t, v in zip(y, episode, strict=True)
            ),
            f"Invalid independently annotated episodes: {aid}",
        )
        episode_owners.update(eps_set)
        result.append(
            Acquisition(
                aid,
                group["site"],
                {k: values[k] for k in MODELS},
                y,
                episode,
                tuple(sorted(eps)),
            )
        )
    return result


def counts_at(y, score, threshold):
    if not len(y):
        return dict(tp=0, fp=0, tn=0, fn=0, benign=0, attacks=0, fpr=None, recall=None)
    c = operating.confusion_at(y, score, threshold)
    n, p = c.tn + c.fp, c.tp + c.fn
    return dict(
        **asdict(c),
        benign=n,
        attacks=p,
        fpr=c.fp / n if n else None,
        recall=c.tp / p if p else None,
    )


def slot_cap(n, units):
    return n * units // DENOMINATOR


def tied_thresholds(scores):
    from .unsw_benign_threshold import select_benign_thresholds

    n = len(scores)
    if not n:
        return {}
    # The existing selector accepts floats. An interior point in the exact
    # count bin avoids floating-point multiplication at an integer boundary.
    budgets = {units: (slot_cap(n, units) + 0.5) / n for units in BUDGETS}
    receipts = select_benign_thresholds(scores, tuple(budgets.values()))
    result = {}
    for units, request in budgets.items():
        point = receipts[str(request)]
        cap = slot_cap(n, units)
        require(point["maximum_false_positives"] == cap, "Integer tie budget changed")
        threshold = point["threshold"]
        fp = int(np.count_nonzero(scores >= np.float32(threshold)))
        require(
            fp == point["false_positives"] and fp <= cap, "Tied boundary count mismatch"
        )
        result[units] = dict(
            threshold=threshold,
            benign=n,
            fp=fp,
            cap=cap,
            unused=cap - fp,
            calibration_zero_alerts=fp == 0,
            cutoff_above_score_ceiling=threshold > 1.0,
        )
    return result


def insufficient(reason):
    return dict(status="INSUFFICIENT_SUPPORT", reason=reason, threshold=None)


def fit_policies(calibration, original):
    sites = {g.site for g in calibration if len(g.target)}
    points = {}
    for model in MODELS:
        pooled = np.concatenate([g.scores[model] for g in calibration])
        pool = tied_thresholds(pooled)
        individual = {g.id: tied_thresholds(g.scores[model]) for g in calibration}
        for units in BUDGETS:
            key = str(units)
            baseline = original[model].get(key)
            fixed = (
                dict(status="AVAILABLE", threshold=baseline)
                if baseline is not None
                else dict(status="UNAVAILABLE_ORIGINAL_BUDGET", threshold=None)
            )
            empirical = insufficient(
                "pooled calibration requires two sites and ten FP slots"
            )
            conservative = insufficient(
                "all registered calibration acquisitions require ten FP slots, at least three acquisitions and two sites"
            )
            if (
                len(sites) >= MIN_CAL_SITES
                and slot_cap(len(pooled), units) >= MIN_SLOTS
            ):
                empirical = dict(status="AVAILABLE", **pool[units])
            if (
                len(sites) >= MIN_CAL_SITES
                and len(calibration) >= MIN_C_ACQUISITIONS
                and all(
                    slot_cap(len(g.target), units) >= MIN_SLOTS for g in calibration
                )
            ):
                local = {g.id: individual[g.id][units] for g in calibration}
                threshold = max(t["threshold"] for t in local.values())
                counts = {}
                for g in calibration:
                    count = int(
                        np.count_nonzero(g.scores[model] >= np.float32(threshold))
                    )
                    cap = local[g.id]["cap"]
                    require(
                        count <= cap, "Conservative cutoff violates an acquisition cap"
                    )
                    counts[g.id] = dict(
                        benign=len(g.target), fp=count, cap=cap, unused=cap - count
                    )
                conservative = dict(
                    status="AVAILABLE",
                    threshold=threshold,
                    local=local,
                    calibration=counts,
                    cutoff_above_score_ceiling=threshold > 1.0,
                )
            points.setdefault(model, {})[key] = dict(
                original=fixed,
                pooled_benign=empirical,
                maximum_acquisition=conservative,
            )
    return points


def partial_auc(curve, n, p, units):
    """Raw area and mean TPR to the budget on the linearly joined tie curve."""
    alpha = units / DENOMINATOR
    fpr, tpr = curve["fp"] / n, curve["tp"] / p
    end = int(np.searchsorted(fpr, alpha, side="right"))
    xs, ys = fpr[:end], tpr[:end]
    if xs[-1] < alpha:
        y_end = ys[-1] + (tpr[end] - ys[-1]) * (alpha - xs[-1]) / (fpr[end] - xs[-1])
        xs, ys = np.r_[xs, alpha], np.r_[ys, y_end]
    area = float(np.sum(np.diff(xs) * (ys[1:] + ys[:-1]) * 0.5))
    return dict(status="AVAILABLE", area=area, mean_tpr=area / alpha)


def ranking(y, score):
    n = int(np.count_nonzero(y == 0))
    p = len(y) - n
    result = dict(
        benign=n,
        attacks=p,
        status="AVAILABLE",
        average_precision=None,
        partial_roc_auc={},
    )
    if n and p:
        result["average_precision"] = operating.independent_ranking(y, score)[
            "average_precision"
        ]
        curve = operating.threshold_curve(y, score)
    else:
        result.update(status="INSUFFICIENT_BOTH_CLASSES")
    for units in BUDGETS:
        key = str(units)
        if not n or not p:
            outcome = dict(status="INSUFFICIENT_BOTH_CLASSES", area=None, mean_tpr=None)
        elif slot_cap(n, units) == 0:
            outcome = dict(
                status="INSUFFICIENT_BENIGN_RESOLUTION", area=None, mean_tpr=None
            )
        else:
            outcome = partial_auc(curve, n, p, units)
        result["partial_roc_auc"][key] = outcome
    return result


def percentile_interval(pairs):
    """Resample whole contributing independent networks for an observation rate."""
    usable = np.asarray([(a, b) for a, b in pairs if b], dtype=np.int64).reshape(-1, 2)
    n = len(usable)
    if n < MIN_INTERVAL_SITES:
        return dict(status="INSUFFICIENT_INDEPENDENT_SITES", sites=n, interval=None)
    event_sites = int(np.count_nonzero(usable[:, 0]))
    non_event_sites = int(np.count_nonzero(usable[:, 0] < usable[:, 1]))
    rates = usable[:, 0] / usable[:, 1]
    if min(event_sites, non_event_sites) < 3 or np.all(rates == rates[0]):
        return dict(
            status="INSUFFICIENT_SITE_EVENT_VARIATION",
            sites=n,
            event_sites=event_sites,
            non_event_sites=non_event_sites,
            interval=None,
        )
    rng = np.random.default_rng(SEED)
    sample = usable[rng.integers(0, n, (BOOTSTRAPS, n))].sum(axis=1)
    low, high = np.quantile(sample[:, 0] / sample[:, 1], [0.025, 0.975])
    return dict(
        status="EXPLORATORY_SITE_BOOTSTRAP",
        sites=n,
        replicates=BOOTSTRAPS,
        interval=[float(low), float(high)],
    )


def episode_counts(group, score, threshold):
    annotated = group.episode_ids
    known = annotated != None  # noqa: E711 - vectorized comparison
    covered = {v for v in annotated[known]}
    detected = {v for v in annotated[known & (score >= np.float32(threshold))]}
    n = len(group.episodes)
    return dict(
        status="AVAILABLE" if n else "NO_INDEPENDENT_EPISODE_ANNOTATIONS",
        registered=n,
        with_native_positives=len(covered),
        detected=len(detected),
        attack_rows_without_episode=int(np.count_nonzero((group.target == 1) & ~known)),
        coverage=len(detected) / n if n else None,
    )


def fixed_point(final, model, units, policy):
    threshold = policy["threshold"]
    if threshold is None:
        return dict(status=policy["status"], reason=policy.get("reason"), counts=None)
    rows = []
    by_site = {}
    for g in final:
        result = counts_at(g.target, g.scores[model], threshold)
        cap = slot_cap(result["benign"], units)
        result.update(
            acquisition=g.id,
            site=g.site,
            fp_cap=cap,
            benign_resolution=(
                "INADEQUATE"
                if not cap
                else "RESOLVABLE_LOW_SUPPORT" if cap < MIN_SLOTS else "TARGET_SUPPORT"
            ),
            meets_empirical_budget=result["fp"] <= cap if result["benign"] else None,
            episodes=episode_counts(g, g.scores[model], threshold),
        )
        rows.append(result)
        a = by_site.setdefault(g.site, {"tp": 0, "fp": 0, "tn": 0, "fn": 0})
        for field in a:
            a[field] += result[field]
    sums = {k: sum(r[k] for r in rows) for k in ("tp", "fp", "tn", "fn")}
    n, p = sums["tn"] + sums["fp"], sums["tp"] + sums["fn"]
    site_rows = [dict(site=k, **v) for k, v in sorted(by_site.items())]
    observed_fpr = [r["fpr"] for r in rows if r["fpr"] is not None]
    observed_recall = [r["recall"] for r in rows if r["recall"] is not None]
    ep = {
        k: sum(r["episodes"][k] for r in rows)
        for k in (
            "registered",
            "with_native_positives",
            "detected",
            "attack_rows_without_episode",
        )
    }
    return dict(
        status="AVAILABLE",
        threshold=threshold,
        acquisitions=rows,
        sites=site_rows,
        counts=dict(
            **sums,
            benign=n,
            attacks=p,
            fpr=sums["fp"] / n if n else None,
            recall=sums["tp"] / p if p else None,
            fp_cap=slot_cap(n, units),
            meets_empirical_budget=sums["fp"] <= slot_cap(n, units) if n else None,
        ),
        acquisition_fpr_range=(
            [min(observed_fpr), max(observed_fpr)] if observed_fpr else None
        ),
        acquisition_recall_range=(
            [min(observed_recall), max(observed_recall)] if observed_recall else None
        ),
        supported_acquisitions=sum(
            r["benign_resolution"] == "TARGET_SUPPORT" for r in rows
        ),
        episodes=dict(
            **ep,
            coverage=ep["detected"] / ep["registered"] if ep["registered"] else None,
        ),
        group_uncertainty=dict(
            fpr=percentile_interval([(g["fp"], g["fp"] + g["tn"]) for g in site_rows]),
            recall=percentile_interval(
                [(g["tp"], g["tp"] + g["fn"]) for g in site_rows]
            ),
        ),
    )


def evaluate_points(final, points):
    metrics = {}
    for model in MODELS:
        y = np.concatenate([g.target for g in final])
        s = np.concatenate([g.scores[model] for g in final])
        metrics[model] = dict(
            ranking=ranking(y, s),
            acquisition_rankings={
                g.id: ranking(g.target, g.scores[model]) for g in final
            },
            decisions={
                str(units): {
                    name: fixed_point(final, model, units, point)
                    for name, point in points[model][str(units)].items()
                }
                for units in BUDGETS
            },
        )
    return metrics


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=["fit", "evaluate"])
    for name in ("plan", "model-lock", "artifact-root", "scores"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("plan-sha256", "model-sha256", "scores-sha256"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--policy-sha256")
    args = parser.parse_args(argv)
    plan = verify_plan(args.plan, args.plan_sha256, args.model_sha256)
    lock = verify_lock(
        args.model_lock, args.model_sha256, args.artifact_root, plan["mode"]
    )
    dest = args.plan.parent / "receipts" / args.plan_sha256
    binding = dict(
        version=1,
        plan_sha256=args.plan_sha256,
        model_sha256=args.model_sha256,
        mode=plan["mode"],
        spec=policy_spec(),
        implementation=implementation(),
    )
    role = "calibration" if args.stage == "fit" else "final"
    entries = score_manifest(
        args.scores, args.scores_sha256, plan, args.plan_sha256, role
    )
    policy_path = dest / "policy.json"
    if args.stage == "fit":
        if policy_path.exists():
            raise FileExistsError(policy_path)
        data = load_acquisitions(args.scores, entries, args.plan, plan, role)
        out = policy_path
        publish(
            out,
            dict(
                **binding,
                status="POLICY_FROZEN",
                calibration_sha256=args.scores_sha256,
                calibration_support={g.id: len(g.target) for g in data},
                points=fit_policies(data, lock["original"]),
            ),
        )
    else:
        require(
            args.policy_sha256 is not None,
            "An externally recorded policy SHA-256 is required",
        )
        policy = read_json(policy_path, args.policy_sha256)
        require(
            all(policy.get(k) == v for k, v in binding.items())
            and policy.get("status") == "POLICY_FROZEN",
            "Policy is not bound to this plan, artifacts and implementation",
        )
        receipt = dict(
            **binding,
            policy_sha256=args.policy_sha256,
            final_manifest_sha256=args.scores_sha256,
        )
        # Claim before opening final score/label tables. Failures remain visible for the custodian.
        publish(
            dest / "final_claim.json", dict(**receipt, status="FINAL_ACCESS_CLAIMED")
        )
        final = load_acquisitions(args.scores, entries, args.plan, plan, role)
        out = dest / "evaluation.json"
        publish(
            out,
            dict(
                **receipt,
                status="FINAL_EVALUATION_CONSUMED",
                metrics=evaluate_points(final, policy["points"]),
            ),
        )
    print(digest(out), out)


if __name__ == "__main__":
    main()
