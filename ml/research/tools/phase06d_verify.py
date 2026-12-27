"""Verify the archived Phase 6D inputs, synthetic receipts and authored files."""

import argparse
import json
from pathlib import Path
import re

from intriqo_ml.research.threshold_robustness import (
    BUDGETS,
    FEB_RECEIPT,
    MODELS,
    digest,
    implementation,
    publish,
    require,
    verify,
    verify_lock,
)

ARTIFACT_ROOT = Path("/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived")
REPO = Path(__file__).resolve().parents[2]
WORKSPACE = [
    "research/THRESHOLD_ROBUSTNESS_PROTOCOL.md",
    "research/INDEPENDENT_VALIDATION_PLAN.md",
    "research/PHASE_06D_HANDOFF.md",
    "research/tools/phase06d_fixture.py",
    "research/tools/phase06d_inputs.py",
    "research/tools/phase06d_verify.py",
    "src/intriqo_ml/research/threshold_robustness.py",
    "tests/unit/test_threshold_robustness.py",
]
ARCHIVE = [
    "admission_decision.json",
    "local_inventory.json",
    "frozen_artifacts.json",
    "protocol_spec.json",
    "synthetic_resources.txt",
    "synthetic_run.log",
    "tests.txt",
]


def read(path):
    return json.loads(path.read_text())


def manifest(paths, parent):
    return {
        str(p.relative_to(parent)): dict(sha256=digest(p), bytes=p.stat().st_size)
        for p in sorted(paths)
    }


def synthetic_files(path):
    return manifest((p for p in path.rglob("*") if p.is_file()), path)


def check(out, root):
    verify(root / "phase_06b/consumption.json", FEB_RECEIPT)
    decision = read(out / "admission_decision.json")
    require(
        decision["decision"] == "NEW_DATA_REQUIRED"
        and decision["real_calibration_runs"]
        == decision["new_inference_passes"]
        == decision["final_populations_consumed"]
        == 0
        and decision["admitted_calibration"] == decision["admitted_final"] == [],
        "Phase 6D admission status changed",
    )
    verify(out / "local_inventory.json", decision["inventory_sha256"])
    verify(out / "protocol_spec.json", decision["protocol_sha256"])
    verify_lock(
        out / "frozen_artifacts.json", decision["model_sha256"], root, "independent"
    )
    fixture = out / "synthetic"
    plan_sha = digest(fixture / "plan.json")
    origin = fixture / "receipts" / plan_sha
    policy, claim, evaluation = [
        read(origin / name)
        for name in ("policy.json", "final_claim.json", "evaluation.json")
    ]
    for receipt in (policy, claim, evaluation):
        require(
            receipt["mode"] == "synthetic"
            and receipt["plan_sha256"] == plan_sha
            and receipt["model_sha256"] == digest(fixture / "model.json")
            and receipt["implementation"] == implementation(),
            "Wrong synthetic binding",
        )
    require(
        policy["status"] == "POLICY_FROZEN"
        and claim["status"] == "FINAL_ACCESS_CLAIMED"
        and evaluation["status"] == "FINAL_EVALUATION_CONSUMED"
        and sum(policy["calibration_support"].values()) == 12000,
        "Synthetic receipt sequence changed",
    )
    verify(fixture / "calibration.json", policy["calibration_sha256"])
    for receipt in (claim, evaluation):
        verify(origin / "policy.json", receipt["policy_sha256"])
        verify(fixture / "final.json", receipt["final_manifest_sha256"])
    for model in MODELS:
        g = evaluation["metrics"][model]
        require(
            g["ranking"]["benign"] == 3743
            and g["ranking"]["attacks"] == 57
            and set(g["decisions"]) == {str(b) for b in BUDGETS},
            "Synthetic final totals changed",
        )
        for key, candidates in policy["points"][model].items():
            require(
                candidates["original"]["status"]
                == ("UNAVAILABLE_ORIGINAL_BUDGET" if int(key) < 10 else "AVAILABLE"),
                "Synthetic original support differs",
            )
            for point in g["decisions"][key].values():
                if point["counts"] is None:
                    continue
                require(
                    all(
                        sum(a[k] for a in point["acquisitions"]) == point["counts"][k]
                        for k in ("tp", "fp", "tn", "fn")
                    )
                    and point["group_uncertainty"]["fpr"]["interval"] is None,
                    "Synthetic decision audit failed",
                )
    tests = re.search(r"(\d+) passed\b", (out / "tests.txt").read_text())
    require(tests is not None, "Missing passing test receipt")
    return int(tests.group(1))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=ARTIFACT_ROOT)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--seal", action="store_true")
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    out = args.out or args.root / "phase_06d"
    n = check(out, args.root)
    if args.compare:
        original, copy = [synthetic_files(d) for d in (out / "synthetic", args.compare)]
        require(
            original == copy,
            f"Reproduction differs: {sorted(k for k in original.keys()|copy.keys() if original.get(k)!=copy.get(k))}",
        )
        print(f"{len(original)} synthetic files reproduced byte-for-byte.")
    path = out / "artifact_manifest.json"
    if args.seal:
        artifacts = [out / name for name in ARCHIVE] + [
            p for p in (out / "synthetic").rglob("*") if p.is_file()
        ]
        publish(
            path,
            dict(
                version=1,
                status="NEW_DATA_REQUIRED",
                targeted_tests_passed=n,
                source=manifest([REPO / k for k in WORKSPACE], REPO),
                generated=manifest(artifacts, out),
            ),
        )
    result = read(path)
    require(
        result["status"] == "NEW_DATA_REQUIRED"
        and result["targeted_tests_passed"] == n,
        "Unexpected sealed status",
    )
    for base, key in ((REPO, "source"), (out, "generated")):
        for name, meta in result[key].items():
            require(
                verify(base / name, meta["sha256"]).stat().st_size == meta["bytes"],
                f"Bytes changed: {name}",
            )
    print(
        f"Verified Phase 6D: {len(result['generated'])} generated files, {len(result['source'])} workspace files, {n} passing tests."
    )


if __name__ == "__main__":
    main()
