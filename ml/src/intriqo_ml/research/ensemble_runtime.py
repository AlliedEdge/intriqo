"""Verified constituent inference across the two qualified Python environments."""

import json
import subprocess
from pathlib import Path

import numpy as np

from .native_ensemble import CANDIDATES, Ensemble, checked
from .unsw_native_fit_v3 import load_model, scores


class Constituents:
    def __init__(self, root, artifacts, device, *, primary=None):
        self.root = Path(root)
        self.device = device
        from .native_ensemble import verify

        if primary is None:
            for f, h in artifacts.items():
                verify(self.root / f, h)
            rf = self.root / "phase_04d/rf_cpu/model.joblib"
            xgb = self.root / "phase_04d/xgb_cuda/model.ubj"
            interpreter = self.root / "phase_03c/torch-cu130-env-v1/bin/python"
            extra = []
        else:
            # Phase 7A uses verified snapshots and a separately trusted interpreter.
            from ..shadow_bundle import load_bundle

            directory, interpreter = primary
            artifacts, rf, xgb = load_bundle(directory, self.root)
            extra = [artifacts["phase_05b/lstm_l16/" + name]
                     for name in ("final.pt", "normalisation.npz")]
        self.rf = load_model("rf_cpu", rf)
        self.xgb = load_model("xgb_cuda", xgb)
        self.xgb.set_params(device=device, n_jobs=4)
        if self.rf.n_features_in_ != 19 or self.xgb.n_features_in_ != 19:
            raise ValueError("incompatible feature width")
        if any(list(model.classes_) != [0, 1] for model in (self.rf, self.xgb)):
            raise ValueError("unexpected class order")
        self.worker = subprocess.Popen(
            [
                str(interpreter),
                "-m",
                "intriqo_ml.research.ensemble_lstm_worker",
                str(self.root / "phase_05b"),
                device,
                artifacts["phase_05b/protocol.json"],
                *extra,
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )
        try:
            self.environment = json.loads(self.worker.stdout.readline())
        except BaseException:
            self.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def close(self):
        self.worker.stdin.close()
        try:
            self.worker.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.worker.kill()
            self.worker.wait()
        self.worker.stdout.close()

    def recurrent(self, windows, lengths, length):
        n = len(windows)
        if (
            not 0 < n <= 512
            or windows.dtype != np.float32
            or windows.shape != (n, length, 19)
        ):
            raise ValueError("incompatible sequence tensor")
        if not np.isfinite(windows).all() or (windows < 0).any():
            raise ValueError("invalid sequence tensor")
        if (
            lengths.shape != (n,)
            or lengths.dtype.kind not in "iu"
            or (lengths < 1).any()
            or (lengths > length).any()
        ):
            raise ValueError("invalid lengths")
        inp = self.worker.stdin
        inp.write(f"{length} {n}\n".encode())
        inp.write(lengths.astype("<i8").tobytes())
        inp.write(windows.astype("<f4", copy=False).tobytes())
        inp.flush()
        raw = self.worker.stdout.read(4 * n)
        if len(raw) != 4 * n:
            raise RuntimeError("missing LSTM output")
        return checked(np.frombuffer(raw, "<f4").copy())

    def predict(self, kind, features, windows, lengths):
        result = {}
        if features.dtype != np.float32 or features.shape != (len(lengths), 19):
            raise ValueError("incompatible features")
        for k in CANDIDATES[kind]:
            if k in ("rf", "xgb"):
                result[k] = scores(getattr(self, k), features)
            elif k == "l1":
                result[k] = self.recurrent(
                    features[:, None, :], np.ones(len(features), np.int64), 1
                )
            else:
                result[k] = self.recurrent(windows, lengths, 16)
        return result


class NativeScorer:
    """Advisory scorer for prequalified records, submitted in receipt order."""

    def __init__(self, directory, manifest_hash):
        self.ensemble = Ensemble(directory, manifest_hash)
        self.models = Constituents(
            self.ensemble.data_root, self.ensemble.config["artifacts"], "cuda"
        )
        self.failed = False

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.models.close()

    def score(self, records, kind="A", budget="0.001"):
        if self.failed:
            raise RuntimeError("scorer invalid after rejected batch")
        if not 0 < len(records) <= 512:
            raise ValueError("batch limit is 512")
        try:
            windows, masks = zip(*(self.ensemble.observe(**row) for row in records))
            features = np.stack([window[-1] for window in windows])
            right = np.zeros((len(records), 16, 19), np.float32)
            lengths = np.array([mask.sum() for mask in masks])
            for i, (window, mask) in enumerate(zip(windows, masks)):
                right[i, : lengths[i]] = window[mask]
            individual = self.models.predict(kind, features, right, lengths)
            result = self.ensemble.decide(kind, individual, budget)
        except BaseException:
            self.failed = True
            raise
        result["observation_ids"] = [row["observation_id"] for row in records]
        result["lengths"] = lengths
        return result
