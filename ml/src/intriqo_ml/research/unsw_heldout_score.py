"""One-time February scorer. Metric analysis reads the sealed outputs separately."""

import argparse
from contextlib import ExitStack
import fcntl
import json
import os
from pathlib import Path
import resource
import subprocess
import time
from collections import Counter

import numpy as np
import pyarrow as pa
import pyarrow.compute as pc
import pyarrow.parquet as pq
import sklearn
import xgboost

from .dataset_qualification import write_json
from .ensemble_runtime import Constituents
from .gpu_monitor import GpuMonitor
from .native_ensemble import (
    BUDGETS,
    CANDIDATES,
    Ensemble,
    F1_NO_IAT,
    checked,
    fuse,
    sha,
    verify,
)
from .unsw_native_fit_v3 import load_model, scores

ROOT = Path("/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived")
HELDOUT_HASH = "495b5f5f4d25c2042c7ab4a48f039adc95ebbb10ce01b36cc745061f92140d67"
ENSEMBLE_HASH = "2e94c138ba9ef337431a5d984e0d9b900013c28050d4cd664914303bc4083e1a"
BASE = ("lr_cpu", "rf_cpu", "xgb_cuda", "cuml_cuda", "lstm_l1", "lstm_l16")
MODELS = BASE + tuple(CANDIDATES)
ROWS = 965892
BATCH = 512
SHARD = 32 * BATCH
FAMILIES = (
    "Analysis",
    "Backdoors",
    "DoS",
    "Exploits",
    "Fuzzers",
    "Generic",
    "Reconnaissance",
    "Shellcode",
    "Worms",
)


def read(path):
    return json.loads(Path(path).read_text())


def load_frozen(root, *, verify_evidence):
    corpus = root / "phase_06a"
    manifest = read(verify(corpus / "evaluation_manifest.json", HELDOUT_HASH))
    if (
        manifest["status"] != "LIMITED_EVALUATION_ONLY"
        or manifest["consumed"]
        or manifest["predictions_generated"]
        or manifest["execution"]["batch"] != BATCH
        or manifest["ordered_features"] != list(F1_NO_IAT)
        or manifest["execution"]["score_dtype"] != "float32"
    ):
        raise ValueError("Incompatible held-out manifest")
    ensemble_path = root / "phase_05c/verified"
    os.environ["INTRIQO_PHASE05C_DATA_ROOT"] = str(root)
    ensemble = Ensemble(ensemble_path, ENSEMBLE_HASH)
    if (
        ensemble.config["primary"] != "A"
        or ensemble.config["primary_budget"] != "0.001"
        or ensemble.config["points"] != manifest["ensemble"]["thresholds"]
    ):
        raise ValueError("Ensemble primary or threshold drift")
    for key, values in ensemble.reference.items():
        if len(values) != 17235:
            raise ValueError(f"Unexpected frozen reference size for {key}")
    frozen_tree_path = root / "phase_04d/frozen_models.json"
    tree = read(
        verify(
            frozen_tree_path,
            manifest["prior_manifests"]["phase_04d/frozen_models.json"],
        )
    )
    lstm_manifest = read(
        verify(
            root / "phase_05b/frozen_artifacts.json",
            manifest["prior_manifests"]["phase_05b/frozen_artifacts.json"],
        )
    )
    seal = read(
        verify(
            root / "phase_05b/sequence_manifest.json",
            lstm_manifest["sequence_manifest_sha256"],
        )
    )
    if tree["ordered_features"] != list(F1_NO_IAT):
        raise ValueError("Tree schema mismatch")
    points = {}
    for key in BASE[:4]:
        spec = tree["models"][key]
        verify(spec["model_path"], spec["model_sha256"])
        verify(spec["fit_report_path"], spec["fit_report_sha256"])
        verify(spec["threshold_receipt_path"], spec["threshold_receipt_sha256"])
        verify(
            root / "phase_04d" / key / "reload_fixture_predictions.parquet",
            spec["reload_fixture_predictions_sha256"],
        )
        points[key] = spec["thresholds"]
    for key in BASE[4:]:
        spec = manifest["constituents"][key]
        verify(spec["model_path"], spec["model_sha256"])
        verify(spec["normalisation_path"], spec["normalisation_sha256"])
        points[key] = read(
            verify(
                root / "phase_05b" / key / "threshold_receipt.json",
                spec["threshold_receipt_sha256"],
            )
        )["points"]
        if points[key] != spec["thresholds"]:
            raise ValueError("LSTM threshold drift")
    points.update(ensemble.config["points"])
    for name, limits in points.items():
        if set(limits) != set(BUDGETS):
            raise ValueError(f"Incomplete thresholds: {name}")
        for point in limits.values():
            exact = float(np.float32(point["threshold"]))
            if not np.isfinite(exact) or exact != point["threshold"]:
                raise ValueError(f"Unrepresentable threshold: {name}")
    for name, path in manifest["evaluation_paths"].items():
        verify(corpus / path, manifest["evaluation_hashes"][f"{name}.parquet"])
    if verify_evidence:
        for path, digest in manifest["artifact_sha256"].items():
            verify(corpus / path, digest)
        for file, digest in seal["files"].items():
            if file.startswith("training_"):
                verify(root / "phase_05b" / file, digest)
    return manifest, tree, ensemble, points


def column_matrix(table):
    return np.column_stack([table[name].to_numpy() for name in F1_NO_IAT])


def packed(features, indices):
    """Gather valid causal rows into the right-padded worker layout."""
    valid = indices >= 0
    lengths = valid.sum(1, dtype=np.int64)
    width = indices.shape[1]
    out = np.zeros((len(indices), width, 19), np.float32)
    out[np.arange(width)[None, :] < lengths[:, None]] = features[indices[valid]]
    return out, lengths


def load_population(root, manifest, validate_history):
    corpus = root / "phase_06a"
    f, y, w = (
        pq.read_table(corpus / manifest["evaluation_paths"][k])
        for k in ("features", "labels", "windows")
    )
    ids = f["observation_id"].combine_chunks()
    if (
        len(ids) != ROWS
        or not ids.equals(y["observation_id"].combine_chunks())
        or not ids.equals(w["observation_id"].combine_chunks())
        or pc.count_distinct(ids).as_py() != ROWS
    ):
        raise ValueError("Evaluation ID join is not one-to-one")
    x = column_matrix(f)
    if f.column_names != ["observation_id", *F1_NO_IAT] or x.dtype != np.float32:
        raise ValueError("F1-no-IAT schema or dtype mismatch")
    if not np.isfinite(x).all() or (x < 0).any():
        raise ValueError("Invalid native feature values")
    target = y["binary_target"].to_numpy()
    if not np.isin(target, [0, 1]).all() or np.bincount(target).tolist() != [
        913965,
        51927,
    ]:
        raise ValueError("Class support mismatch")
    families = y["attack_family"].to_pylist()
    if set(v for v in families if v) != set(FAMILIES) or any(
        bool(v) != bool(t) for v, t in zip(families, target)
    ):
        raise ValueError("Attack family labels incompatible")
    indices = w["l16"].combine_chunks().values.to_numpy().reshape(ROWS, 16)
    mask = (
        w["mask"]
        .combine_chunks()
        .values.to_numpy(zero_copy_only=False)
        .reshape(ROWS, 16)
    )
    ordinals = w["ingest_ordinal"].to_numpy()
    position = np.arange(ROWS, dtype=np.int32)
    lengths = w["valid"].to_numpy()
    if (
        not np.array_equal(w["l1"].to_numpy(), position)
        or not np.array_equal(indices[:, -1], position)
        or np.any(np.diff(ordinals) <= 0)
        or not np.array_equal(mask, indices >= 0)
        or not np.array_equal(mask.sum(1), lengths)
        or not np.array_equal(mask, np.arange(16)[None, :] >= 16 - lengths[:, None])
        or np.any(indices < -1)
        or np.any(indices > position[:, None])
    ):
        raise ValueError("Invalid sequence masks, targets or causality")
    if validate_history:
        path = corpus / "native/provenance.parquet"
        provenance = pq.read_table(
            path,
            columns=[
                "observation_id",
                "parent",
                "engine_instance_id",
                "ingest_ordinal",
                "src_ip",
                "dst_ip",
                "export_reason",
            ],
        ).take(ordinals - 1)
        if not provenance["observation_id"].combine_chunks().equals(
            ids
        ) or not np.array_equal(provenance["ingest_ordinal"].to_numpy(), ordinals):
            raise ValueError("Receipt provenance alignment mismatch")
        columns = [
            provenance[k].to_pylist()
            for k in (
                "parent",
                "engine_instance_id",
                "src_ip",
                "dst_ip",
                "export_reason",
            )
        ]
        seen = {}
        predecessor = np.full(ROWS, -1, np.int32)
        scope = None
        for i, (parent, epoch, src, dst, reason) in enumerate(zip(*columns)):
            if parent != manifest["acquisition"] or reason == "shutdown_flush":
                raise ValueError("Invalid evaluation parent or retirement reason")
            if (parent, epoch) != scope:
                seen.clear()
                scope = (parent, epoch)
            pair = tuple(sorted((src, dst)))
            predecessor[i] = seen.get(pair, -1)
            seen[pair] = i
        current = position
        for col in range(14, -1, -1):
            current = np.where(current >= 0, predecessor[current], -1)
            if not np.array_equal(indices[:, col], current):
                raise ValueError(
                    "Frozen history differs from independent receipt predecessor audit"
                )
    return x, y, w, ids, indices


class CuML:
    def __init__(self, root, path):
        self.worker = subprocess.Popen(
            [
                str(root / "phase_03c/cuml-cu13-env-v1/bin/python"),
                "-m",
                "intriqo_ml.research.heldout_cuml_worker",
                str(path),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )
        try:
            self.environment = json.loads(self.worker.stdout.readline())
        except BaseException:
            self.close()
            raise

    def predict(self, x):
        self.worker.stdin.write(f"{len(x)}\n".encode())
        self.worker.stdin.write(np.ascontiguousarray(x, dtype="<f4").tobytes())
        self.worker.stdin.flush()
        value = self.worker.stdout.read(4 * len(x))
        if len(value) != 4 * len(x):
            raise RuntimeError("Incomplete cuML batch")
        return checked(np.frombuffer(value, "<f4").copy())

    def close(self):
        self.worker.stdin.close()
        try:
            self.worker.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.worker.kill()
            self.worker.wait()
        self.worker.stdout.close()


def fixtures(root, tree, predict, recurrent):
    matrix = root / "phase_04c/prefix31-f1-matrices-v1"
    seals = read(
        verify(matrix / "matrix_manifest.json", tree["matrix_manifest_sha256"])
    )
    training = verify(matrix / "training.parquet", seals["files"]["training"]["sha256"])
    t = next(pq.ParquetFile(training).iter_batches(batch_size=128))
    x = column_matrix(t)
    checks = {}
    for name in BASE[:4]:
        fixture = pq.read_table(
            root / "phase_04d" / name / "reload_fixture_predictions.parquet"
        )
        if t["observation_id"].to_pylist() != fixture["observation_id"].to_pylist():
            raise ValueError("Tree reload fixture IDs differ")
        expected = fixture["probability_attack"].to_numpy()
        result = predict[name](x)
        if not np.array_equal(result, expected):
            raise ValueError(
                f"Tree reload scores differ for {name}: {np.max(np.abs(result-expected))}"
            )
        checks[name] = {"rows": len(x), "max_abs": 0.0, "tolerance": 0.0}
    source = np.load(root / "phase_05b/training_context.npy", mmap_mode="r")
    windows = np.load(root / "phase_05b/training_windows.npy", mmap_mode="r")[:128]
    for length in (1, 16):
        name = f"lstm_l{length}"
        expected = np.load(root / "phase_05b" / name / "reload_fixture_scores.npy")
        padded, n = packed(source, windows[:, -length:])
        result = recurrent(padded, n, length)
        difference = float(np.max(np.abs(result - expected)))
        if difference > 1e-6:
            raise ValueError(
                f"LSTM reload fixture exceeded original tolerance: {difference}"
            )
        checks[name] = {"rows": len(x), "max_abs": difference, "tolerance": 1e-6}
    return checks


def use_or_score(root, out, stack, resume):
    if (out / "predictions_manifest.json").exists() or (
        out / "consumption.json"
    ).exists():
        raise ValueError(
            "February has a sealed evaluation. Use saved predictions for analysis."
        )
    existing = (out / "started.json").exists()
    if existing and not resume:
        raise ValueError(
            "Evaluation already started. Resume only after a technical interruption."
        )
    if resume and not existing:
        raise ValueError("No interrupted run to resume")
    t = time.perf_counter()
    manifest, tree, ensemble, points = load_frozen(root, verify_evidence=not existing)
    x, y, w, ids, indices = load_population(
        root, manifest, validate_history=not existing
    )
    model_dir = root / "phase_04d"
    models = stack.enter_context(
        Constituents(root, ensemble.config["artifacts"], "cuda")
    )
    lr = load_model("lr_cpu", model_dir / "lr_cpu/model.joblib")
    if list(lr.classes_) != [0, 1] or lr.n_features_in_ != 19:
        raise ValueError("Unexpected logistic regression class or feature order")
    cuml = CuML(root, tree["models"]["cuml_cuda"]["model_path"])
    stack.callback(cuml.close)
    predict = {
        "lr_cpu": lambda a: scores(lr, a),
        "rf_cpu": lambda a: scores(models.rf, a),
        "xgb_cuda": lambda a: scores(models.xgb, a),
        "cuml_cuda": cuml.predict,
    }
    checks = fixtures(root, tree, predict, models.recurrent)
    if any(np.sum(y["binary_target"].to_numpy() == i) == 0 for i in (0, 1)):
        raise ValueError("Class support changed")
    frozen = {
        "phase6a_manifest_sha256": HELDOUT_HASH,
        "phase5c_manifest_sha256": ENSEMBLE_HASH,
        "batch_size": BATCH,
        "shard_rows": SHARD,
        "models": list(MODELS),
        "fixture_parity": checks,
        "rf_reference": "rf_cpu",
        "primary": ["A", "0.001"],
        "thresholds": points,
        "backends": {
            "sklearn": sklearn.__version__,
            "xgboost": xgboost.__version__,
            "lstm": models.environment,
            "cuml": cuml.environment,
            "numpy": np.__version__,
        },
        "scorer_sha256": sha(__file__),
        "cuml_worker_sha256": sha(Path(__file__).with_name("heldout_cuml_worker.py")),
    }
    if existing:
        if read(out / "started.json") != frozen:
            raise ValueError("Resume must use identical frozen configuration")
    else:
        write_json(out / "started.json", frozen)
    if not (out / "integrity.json").exists():
        write_json(
            out / "integrity.json",
            {
                "aligned_rows": ROWS,
                "history_rows_verified": ROWS,
                "support": {"0": 913965, "1": 51927},
                "families": list(FAMILIES),
                "fixture_parity": checks,
                "preflight_seconds": time.perf_counter() - t,
            },
        )
    attempt = 1 + len(list(out.glob("gpu_parent_*.jsonl")))
    monitors = {}
    for name, pid in (
        ("parent", os.getpid()),
        ("lstm", models.worker.pid),
        ("cuml", cuml.worker.pid),
    ):
        monitor = GpuMonitor(out / f"gpu_{name}_{attempt}.jsonl", pid=pid)
        monitor.start()
        monitors[name] = monitor
    started = time.perf_counter()
    shards = []
    try:
        for begin in range(0, ROWS, SHARD):
            end = min(begin + SHARD, ROWS)
            folder = out / f"shard_{begin:07d}"
            partial = folder.with_suffix(".partial")
            if folder.exists():
                receipt = read(folder / "receipt.json")
                verify(folder / "scores.parquet", receipt["sha256"])
                pred = pq.read_table(
                    folder / "scores.parquet", columns=["observation_id"]
                )
                if (
                    not pred["observation_id"]
                    .combine_chunks()
                    .equals(ids.slice(begin, end - begin))
                ):
                    raise ValueError("Interrupted shard contains different IDs")
                shards.append(receipt)
                continue
            if partial.exists():
                partial.rename(out / f"{partial.name}.interrupted.{time.time_ns()}")
            partial.mkdir()
            duration = Counter()
            started_shard = time.perf_counter()
            vectors = {name: [] for name in BASE}
            for offset in range(begin, end, BATCH):
                stop = min(offset + BATCH, end)
                batch = x[offset:stop]
                tick = time.perf_counter()
                history, lengths = packed(x, indices[offset:stop])
                duration["sequence"] += time.perf_counter() - tick
                for name, run in predict.items():
                    tick = time.perf_counter()
                    vectors[name].append(run(batch))
                    duration[name] += time.perf_counter() - tick
                for length, rows, n in (
                    (1, batch[:, None, :], np.ones(len(batch), dtype=np.int64)),
                    (16, history, lengths),
                ):
                    name = f"lstm_l{length}"
                    tick = time.perf_counter()
                    vectors[name].append(models.recurrent(rows, n, length))
                    duration[name] += time.perf_counter() - tick
            values = {name: np.concatenate(blocks) for name, blocks in vectors.items()}
            constituent = {
                k: values[v]
                for k, v in (
                    ("rf", "rf_cpu"),
                    ("xgb", "xgb_cuda"),
                    ("l1", "lstm_l1"),
                    ("l16", "lstm_l16"),
                )
            }
            for name in CANDIDATES:
                tick = time.perf_counter()
                values[name] = fuse(name, constituent, ensemble.reference)
                duration[name] += time.perf_counter() - tick
            pq.write_table(
                pa.table({"observation_id": ids.slice(begin, end - begin), **values}),
                partial / "scores.parquet",
                compression="zstd",
            )
            receipt = {
                "start": begin,
                "end": end,
                "file": str((folder / "scores.parquet").relative_to(out)),
                "sha256": sha(partial / "scores.parquet"),
                "bytes": (partial / "scores.parquet").stat().st_size,
                "seconds": dict(duration),
                "wall_seconds": time.perf_counter() - started_shard,
                "batch_calls": (end - begin + BATCH - 1) // BATCH,
            }
            write_json(partial / "receipt.json", receipt)
            partial.rename(folder)
            shards.append(receipt)
            print(f"Committed {end:,}/{ROWS:,} observations", flush=True)
    finally:
        telemetry = {name: monitor.stop() for name, monitor in monitors.items()}
        write_json(
            out / f"resources_{attempt}.json",
            {
                "telemetry": telemetry,
                "scoring_attempt_seconds": time.perf_counter() - started,
                "parent_peak_rss_kib": resource.getrusage(
                    resource.RUSAGE_SELF
                ).ru_maxrss,
                "preflight_plus_attempt_seconds": time.perf_counter() - t,
            },
        )
    cumul = Counter()
    for shard in shards:
        cumul.update(shard["seconds"])
    write_json(
        out / "predictions_manifest.json",
        {
            "rows": ROWS,
            "models": list(MODELS),
            "shards": shards,
            "batch_calls": sum(s["batch_calls"] for s in shards),
            "inference_and_preparation_seconds": dict(cumul),
            "committed_shard_seconds": sum(s["wall_seconds"] for s in shards),
            "prediction_bytes": sum(s["bytes"] for s in shards),
            "started_sha256": sha(out / "started.json"),
            "attempts": attempt,
        },
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()
    out = args.root / "phase_06b"
    out.mkdir(exist_ok=True)
    with (out / "evaluation.lock").open("a+") as lock, ExitStack() as stack:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        use_or_score(args.root, out, stack, args.resume)


if __name__ == "__main__":
    main()
