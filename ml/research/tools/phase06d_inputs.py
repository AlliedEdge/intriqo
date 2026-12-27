"""Inventory local sources and pin Phase 6D's inherited model artifacts."""

import argparse
from collections import Counter
from pathlib import Path
import zipfile

from intriqo_ml.research.threshold_robustness import (
    FEB_RECEIPT,
    NATIVE_FILES,
    digest,
    policy_spec,
    publish,
    read_json,
    require,
    verify_lock,
)

DATA = Path("/run/media/rayan/Workspace/08_Datasets")
REPO = Path(__file__).resolve().parents[2]
RAW_SUFFIXES = {".pcap", ".pcapng", ".cap"}


def inventory(data):
    roots = {}
    for directory in sorted(data.iterdir()):
        if directory.name.startswith(".") or not directory.is_dir():
            continue
        files = [p for p in sorted(directory.rglob("*")) if p.is_file()]
        raw = [p for p in files if p.suffix.lower() in RAW_SUFFIXES]
        roots[directory.name] = dict(
            files=len(files),
            bytes=sum(p.stat().st_size for p in files),
            raw_captures=[
                dict(file=str(p.relative_to(data)), bytes=p.stat().st_size) for p in raw
            ],
            suffixes=dict(Counter(p.suffix.lower() for p in files)),
        )
    zip_inventory = {}
    for p in sorted((data / "ZipFiles").glob("*.zip")):
        result = dict(bytes=p.stat().st_size)
        try:
            with zipfile.ZipFile(p) as z:
                entries = [f for f in z.infolist() if not f.is_dir()]
                result.update(
                    status="CENTRAL_DIRECTORY_READ",
                    counts=dict(
                        Counter(Path(f.filename).suffix.lower() for f in entries)
                    ),
                    raw_uncompressed_bytes=sum(
                        f.file_size
                        for f in entries
                        if Path(f.filename).suffix.lower() in RAW_SUFFIXES
                    ),
                )
        except zipfile.BadZipFile as exc:
            result.update(status="CENTRAL_DIRECTORY_UNREADABLE", error=str(exc))
        zip_inventory[p.name] = result
    prior_paths = [
        REPO / "research/manifests/dataset_integrity.json",
        REPO / "research/manifests/capture_inspection.json",
        REPO / "research/manifests/genis_smb_full_inspection.json",
        REPO / "research/manifests/phase_02b_pilot_manifest.json",
        REPO / "research/manifests/phase_02c_admission.json",
    ]
    return dict(
        inspection="stat and ZIP central directory only",
        roots=roots,
        zip_inventory=zip_inventory,
        repo_raw_captures=[
            str(p.relative_to(REPO.parent))
            for d in (REPO.parent / "datasets", REPO.parent / "pcaps")
            for p in sorted(d.rglob("*"))
            if p.is_file() and p.suffix.lower() in RAW_SUFFIXES
        ],
        prior_contracts={str(p.relative_to(REPO)): digest(p) for p in prior_paths},
    )


def inherited_lock(root):
    consumed = read_json(root / "phase_06b/consumption.json", FEB_RECEIPT)
    former = root / "phase_06a/evaluation_manifest.json"
    qualification = read_json(former, consumed["phase6a_manifest_sha256"])
    tree_path = "phase_04d/frozen_models.json"
    lstm_path = "phase_05b/frozen_artifacts.json"
    ensemble_path = "phase_05c/verified/manifest.json"
    model_digests = {
        k: qualification["prior_manifests"][k]
        for k in (tree_path, lstm_path, ensemble_path)
    }
    tree, lstm, ensemble = [
        read_json(root / k, model_digests[k])
        for k in (tree_path, lstm_path, ensemble_path)
    ]
    cfg = read_json(
        root / "phase_05c/verified/ensemble.json", ensemble["files"]["ensemble.json"]
    )
    require(
        consumed["phase5c_manifest_sha256"] == model_digests[ensemble_path]
        and cfg["primary"] == "A"
        and tree["primary_reference_model"] == "rf_cpu"
        and cfg["features"] == policy_spec()["ordered_features"],
        "Historical model role or schema mismatch",
    )
    model_digests.update(
        {
            "phase_05c/verified/" + name: ensemble["files"][name]
            for name in (
                "ensemble.json",
                "reference_l16.npy",
                "reference_rf.npy",
                "reference_xgb.npy",
            )
        }
    )
    for name in ("rf_cpu", "xgb_cuda", "lr_cpu", "cuml_cuda"):
        m = tree["models"][name]
        for path_key, hash_key in (
            ("model_path", "model_sha256"),
            ("threshold_receipt_path", "threshold_receipt_sha256"),
        ):
            rel = str(Path(m[path_key]).relative_to(root))
            model_digests[rel] = m[hash_key]
    for name in ("lstm_l1", "lstm_l16"):
        namespace = f"phase_05b/{name}/"
        point = lstm["models"][name]
        model_digests[namespace + "final.pt"] = point["model_sha256"]
        model_digests[namespace + "threshold_receipt.json"] = point[
            "threshold_receipt_sha256"
        ]
        model_digests[namespace + "normalisation.npz"] = cfg["artifacts"][
            namespace + "normalisation.npz"
        ]
    require(
        NATIVE_FILES <= model_digests.keys(), "Inherited model artifact set incomplete"
    )
    original = {}
    for name, points in [
        ("A", cfg["points"]["A"]),
        ("rf_cpu", tree["models"]["rf_cpu"]["thresholds"]),
    ]:
        require(
            points
            == (
                qualification["ensemble"]["thresholds"]["A"]
                if name == "A"
                else qualification["constituents"][name]["thresholds"]
            ),
            f"Historical threshold mismatch: {name}",
        )
        original[name] = {
            str(i): float(points[budget]["threshold"])
            for i, budget in ((10, "0.001"), (50, "0.005"), (100, "0.01"))
        }
    return dict(
        version=1,
        mode="independent",
        spec=policy_spec(),
        files=model_digests,
        original=original,
        inherited_sha256=dict(
            february_consumption=FEB_RECEIPT, qualification_manifest=digest(former)
        ),
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", type=Path, default=DATA)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    data = args.data.resolve()
    root = data / ".intriqo-research-derived"
    out = args.out or root / "phase_06d"
    publish(out / "local_inventory.json", inventory(data))
    lock = inherited_lock(root)
    lock_path = out / "frozen_artifacts.json"
    # Check bytes before writing any acceptance receipt.
    for name, expected in lock["files"].items():
        require(
            digest(root / name) == expected,
            f"Inherited artifact digest mismatch: {name}",
        )
    publish(lock_path, lock)
    verify_lock(lock_path, digest(lock_path), root, "independent")
    publish(out / "protocol_spec.json", policy_spec())
    publish(
        out / "admission_decision.json",
        dict(
            version=1,
            decision="NEW_DATA_REQUIRED",
            admitted_calibration=[],
            admitted_final=[],
            inventory_sha256=digest(out / "local_inventory.json"),
            model_sha256=digest(lock_path),
            protocol_sha256=digest(out / "protocol_spec.json"),
            blockers=dict(
                UNSW="Same laboratory; January diagnostic and February reserved prefix are consumed",
                GeNIS="Independent session lineage and explicit benign provenance unverified; capture method and class confounded",
                CIC="Local CSV/Parquet variants lack original packet input required by F1-no-IAT",
                unreadable_archive="No authenticated independent capture inventory or annotation evidence",
            ),
            new_inference_passes=0,
            real_calibration_runs=0,
            final_populations_consumed=0,
        ),
    )


if __name__ == "__main__":
    main()
