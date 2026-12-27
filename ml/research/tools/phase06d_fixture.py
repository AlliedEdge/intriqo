"""Create deterministic synthetic Phase 6D bundles. Requires no local corpora."""

import argparse
import hashlib
from pathlib import Path

import numpy as np
import pyarrow as pa
import pyarrow.parquet as pq

from intriqo_ml.research.threshold_robustness import (
    ADMISSION_CHECKS,
    LABELS,
    LEDGER,
    SCORES,
    digest,
    main as run_harness,
    policy_spec,
    publish,
)


def fake_hash(name):
    return hashlib.sha256(name.encode()).hexdigest()


def ref(path, root):
    return dict(file=str(path.relative_to(root)), sha256=digest(path))


def make_table(path, schema, columns):
    pq.write_table(
        pa.Table.from_pydict(columns, schema=schema), path, compression="zstd"
    )


def build(root):
    root.mkdir(parents=True, exist_ok=False)
    model_file = root / "fixture-model.json"
    publish(
        model_file,
        {
            "purpose": "synthetic scores only",
            "score_order": ["rf_cpu", "xgb_cuda", "lstm_l16", "A"],
        },
    )
    spec = policy_spec()
    model_path = root / "model.json"
    publish(
        model_path,
        dict(
            mode="synthetic",
            version=1,
            spec=spec,
            files={model_file.name: digest(model_file)},
            original={
                m: {
                    str(b): float(np.float32(v))
                    for b, v in [(10, 0.92), (50, 0.83), (100, 0.79)]
                }
                for m in ["A", "rf_cpu"]
            },
        ),
    )
    model_sha = digest(model_path)
    rng = np.random.default_rng(604)
    scoring = dict(
        batch_size=512,
        ordered_features=spec["ordered_features"],
        scorer_sha256=fake_hash("fixture-scorer"),
        engine_sha256=fake_hash("fixture-engine"),
    )
    groups = []
    bundles = {"calibration": [], "final": []}
    fixtures = [
        ("dev-u", "dev", "development", 16, 0, 0.0),
        ("cal-a", "cal-net-a", "calibration", 4000, 0, 0.0),
        ("cal-b", "cal-net-a", "calibration", 4000, 0, 0.015),
        ("cal-c", "cal-net-b", "calibration", 4000, 0, 0.05),
        ("final-a", "final-net-a", "final", 1800, 30, 0.11),
        ("final-b", "final-net-b", "final", 2000, 27, 0.18),
    ]
    for step, (aid, site, role, n, p, shift) in enumerate(fixtures):
        interval = [step * 10**12, (step + 1) * 10**12]
        ids = [f"{aid}:{i}" for i in range(n)]
        ledger = root / f"{aid}-ids.parquet"
        make_table(
            ledger,
            LEDGER,
            dict(
                observation_id=ids,
                fingerprint=[fake_hash(i) for i in ids],
                annotation_group=[f"{aid}:annotation"] * n,
            ),
        )
        lineage = [f"{site}:capture-system", f"{aid}:acquisition"]
        sources = [fake_hash(aid + ":synthetic-capture")]
        admit = root / f"{aid}-admission.json"
        publish(
            admit,
            dict(
                status="SYNTHETIC",
                acquisition=aid,
                role=role,
                site=site,
                capture_interval_utc_ns=interval,
                dataset="synthetic",
                ledger_sha256=digest(ledger),
                lineage=lineage,
                source_sha256=sources,
                checks={k: True for k in ADMISSION_CHECKS},
                reviewer="synthetic fixture generator",
                feature_names=spec["ordered_features"],
                engine_sha256=scoring["engine_sha256"],
            ),
        )
        groups.append(
            dict(
                acquisition=aid,
                role=role,
                site=site,
                capture_interval_utc_ns=interval,
                dataset="synthetic",
                rows=n,
                lineage=lineage,
                source_sha256=sources,
                ledger=ref(ledger, root),
                admission=ref(admit, root),
            )
        )
        if role == "development":
            continue
        y = np.zeros(n, dtype=np.int8)
        attacked = np.linspace(5, n - 3, p, dtype=int)
        y[attacked] = 1
        ep = [None] * n
        episode_names = (
            [f"{aid}:ep1", f"{aid}:ep2", f"{aid}:ep3-zero-eligible"] if p else []
        )
        for i, j in enumerate(attacked[:-2]):
            ep[j] = episode_names[i % 2]
        raw = np.round(
            np.clip(0.15 + 0.62 * rng.random((n, 3)) + shift, 0, 1), 3
        ).astype(np.float32)
        # A high benign tie exercises an indivisible tail group.
        raw[:13] = np.float32(0.94 + min(shift, 0.06))
        if p:
            raw[attacked] = np.round(rng.uniform(0.79, 1.0, (p, 3)), 3).astype(
                np.float32
            )
        columns = {
            k: raw[:, i] for i, k in enumerate(("rf_cpu", "xgb_cuda", "lstm_l16"))
        }
        columns["A"] = raw.mean(axis=1, dtype=np.float64).astype(np.float32)
        scores = root / f"{aid}-scores.parquet"
        labels = root / f"{aid}-labels.parquet"
        make_table(scores, SCORES, dict(observation_id=ids, **columns))
        make_table(labels, LABELS, dict(observation_id=ids, target=y, episode_id=ep))
        bundles[role].append(
            dict(
                acquisition=aid,
                ledger_sha256=digest(ledger),
                scores=ref(scores, root),
                labels=ref(labels, root),
                episodes=episode_names,
            )
        )
    plan = root / "plan.json"
    publish(
        plan,
        dict(
            version=1,
            mode="synthetic",
            spec=spec,
            scoring=scoring,
            model_sha256=model_sha,
            groups=groups,
        ),
    )
    for role, items in bundles.items():
        publish(
            root / f"{role}.json",
            dict(
                version=1,
                mode="synthetic",
                model_sha256=model_sha,
                plan_sha256=digest(plan),
                role=role,
                scoring=scoring,
                acquisitions=items,
            ),
        )
    return root


def exercise(root):
    plan = root / "plan.json"
    lock = root / "model.json"
    plan_sha = digest(plan)
    common = [
        "--plan",
        str(plan),
        "--plan-sha256",
        plan_sha,
        "--model-lock",
        str(lock),
        "--model-sha256",
        digest(lock),
        "--artifact-root",
        str(root),
    ]

    def bundle(role):
        path = root / f"{role}.json"
        return ["--scores", str(path), "--scores-sha256", digest(path)]

    run_harness(["fit", *common, *bundle("calibration")])
    policy = root / "receipts" / plan_sha / "policy.json"
    run_harness(
        ["evaluate", *common, *bundle("final"), "--policy-sha256", digest(policy)]
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--exercise", action="store_true")
    args = parser.parse_args()
    root = build(args.out)
    if args.exercise:
        exercise(root)
    else:
        print(root)


if __name__ == "__main__":
    main()
