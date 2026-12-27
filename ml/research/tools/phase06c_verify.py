"""Validate derived counts and seal or check the Phase 6C archive."""

import argparse
import platform
from pathlib import Path

import numpy as np
import pandas as pd

from intriqo_ml.research.unsw_post_evaluation import (
    ROOT,
    RECEIPT,
    read,
    save,
    sha,
    verify,
)

REPORTS = [
    "DISTRIBUTION_SHIFT_REPORT",
    "FALSE_POSITIVE_ANALYSIS",
    "LEAKAGE_AND_DEPENDENCE_AUDIT",
    "MATCHED_FPR_COMPARISON",
    "SCIENTIFIC_CONCLUSIONS",
    "PHASE_06C_HANDOFF",
]
SOURCES = [
    "src/intriqo_ml/research/unsw_post_evaluation.py",
    "research/tools/phase06c_audit.py",
    "research/tools/phase06c_figures.py",
    "research/tools/phase06c_verify.py",
    "tests/unit/test_unsw_post_evaluation.py",
]
CONFUSION = ["tp", "fp", "tn", "fn"]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check(root, out):
    verify(root / "phase_06b/consumption.json", RECEIPT)
    addendum = read(root / "phase_06b/consumption_addendum.json")
    summary = read(
        verify(
            root / "phase_06b/checked_metrics/summary.json",
            addendum["verified_summary_sha256"],
        )
    )
    require(
        len(summary["operating_points"]) == 33
        and all(p["fpr"] > p["budget"] for p in summary["operating_points"]),
        "Frozen transfer count differs",
    )
    baseline = {
        p["model"]: p for p in summary["operating_points"] if p["budget"] == 0.001
    }
    expected = [baseline["A"][k] for k in CONFUSION]
    audit = out / "audit"
    report = read(audit / "audit.json")
    require(
        all(report["primary"][k] == baseline["A"][k] for k in CONFUSION),
        "Primary totals differ",
    )
    blocks = pd.read_csv(audit / "frozen_utc_hours.csv")
    require(set(blocks.model) == set(baseline), "Missing hourly models")
    for model, g in blocks.groupby("model"):
        require(
            g[CONFUSION].sum().tolist() == [baseline[model][k] for k in CONFUSION],
            f"Hour counts differ {model}",
        )
    for name in [
        "endpoint_pairs",
        "endpoint_families",
        "source_file_families",
        "protocol_packet_bins",
    ]:
        require(
            pd.read_csv(audit / f"{name}.csv")[CONFUSION].sum().tolist() == expected,
            f"Group totals differ {name}",
        )
    for name in ["source_groups", "tuple_group_groups"]:
        require(
            pd.read_parquet(audit / f"{name}.parquet", columns=CONFUSION).sum().tolist()
            == expected,
            f"Group totals differ {name}",
        )
    for name, g in pd.read_csv(audit / "strata.csv").groupby("dimension"):
        require(
            g[CONFUSION].sum().tolist() == expected, f"Stratum totals differ {name}"
        )
    cases = read(audit / "source_cases.json")
    fn = {c["family"] for c in cases if c["outcome"] == "FN"}
    families = pd.read_csv(root / "phase_06b/checked_metrics/family_recall.csv")
    has_misses = (
        (families.model == "A") & (families.budget == 0.001) & (families.missed > 0)
    )
    require(
        fn == set(families[has_misses].family),
        "Representative FN family coverage differs",
    )
    require(
        any(c["outcome"] == "FP" for c in cases)
        and len({c["observation_id"] for c in cases}) == len(cases),
        "Missing or duplicate source evidence cases",
    )
    matched = pd.read_csv(out / "ranking/matched.csv").set_index(["model", "budget"])
    pairs = pd.read_csv(out / "ranking/matched_pairs.csv")
    require(len(matched) == 66 and len(pairs) == 42, "Matched table lengths")
    require(
        (matched.cap - matched.fp == matched.unused).all()
        and (matched.unused >= 0).all(),
        "Invalid tied cap use",
    )
    next_group = matched.next_group_benign.notna()
    require(
        (
            matched.loc[next_group, "next_group_benign"]
            > matched.loc[next_group, "unused"]
        ).all(),
        "Tie group fits",
    )
    for row in pairs.itertuples():
        a, b = matched.loc[(row.left, row.budget)], matched.loc[(row.right, row.budget)]
        require(
            a.tp - b.tp == row.extra_detections - row.extra_misses == row.net_tp
            and a.fp - b.fp == row.extra_fp - row.avoided_fp == row.net_fp,
            "Matched pair margins differ",
        )
    archives = pd.read_csv(audit / "ranking_cross_check.csv")
    require(
        len(archives) == 66
        and (archives.histogram_tp == archives.archived_tp).all()
        and (archives.histogram_fp == archives.archived_fp).all(),
        "Archived grouped points differ",
    )
    require(
        len(pd.read_csv(audit / "predictors.csv")) == 95
        and len(pd.read_csv(audit / "scores.csv")) == 33,
        "Missing shift strata",
    )


def files(paths, base):
    return {
        str(p.relative_to(base)): {"sha256": sha(p), "bytes": p.stat().st_size}
        for p in sorted(paths)
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--seal", action="store_true")
    args = parser.parse_args()
    out = args.out or args.root / "phase_06c"
    path = out / "artifact_manifest.json"
    check(args.root, out)
    if args.seal:
        generated = [
            p
            for k in ["audit", "ranking", "figures"]
            for p in (out / k).rglob("*")
            if p.is_file()
        ]
        generated += [out / "design.json", out / "tests.txt"]
        sources = [Path(p) for p in SOURCES] + [
            Path(f"research/{name}.md") for name in REPORTS
        ]
        save(
            path,
            dict(
                status="OFFLINE_PHASE_06C_VERIFIED",
                consumption_sha256=RECEIPT,
                historical_scoring_passes=1,
                new_scoring_passes=0,
                python=platform.python_version(),
                pandas=pd.__version__,
                numpy=np.__version__,
                analysis=files(generated, out),
                workspace=files(sources, Path(".")),
            ),
        )
    manifest = read(path)
    for base, records in [
        (out, manifest["analysis"]),
        (Path("."), manifest["workspace"]),
    ]:
        for name, value in records.items():
            require(
                verify(base / name, value["sha256"]).stat().st_size == value["bytes"],
                "Bytes differ",
            )
    print(
        f"Phase 6C verified: {len(manifest['analysis'])} analysis artifacts and {len(manifest['workspace'])} workspace files."
    )


if __name__ == "__main__":
    main()
