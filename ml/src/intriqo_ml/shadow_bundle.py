"""Pinned Phase 5C A loader. Only inference dependencies are opened."""

import hashlib
import io
import json
import os
import stat
from pathlib import Path

from .research.temporal_sequences import F1_NO_IAT

MANIFEST = "2e94c138ba9ef337431a5d984e0d9b900013c28050d4cd664914303bc4083e1a"
THRESHOLD = 0.38190826773643494
RF = "phase_04d/rf_cpu/model.joblib"
XGB = "phase_04d/xgb_cuda/model.ubj"
L16 = "phase_05b/lstm_l16/final.pt"
NORM = "phase_05b/lstm_l16/normalisation.npz"
PROTOCOL = "phase_05b/protocol.json"
FILES = (RF, XGB, L16, NORM, PROTOCOL)


def verified_bytes(root: Path, name: str, digest: str) -> bytes:
    """Deserialize the same bounded snapshot that passed the digest check."""
    path = root / name
    if not root.is_absolute() or path.resolve() != path:
        raise ValueError("absolute local paths without symlinks required")
    with open(
        path,
        "rb",
        opener=lambda p, flags: os.open(p, flags | os.O_NOFOLLOW | os.O_NONBLOCK),
    ) as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > 64 << 20:
            raise ValueError("invalid artifact")
        data = f.read((64 << 20) + 1)
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("artifact digest mismatch")
    return data


def load_bundle(directory: Path, root: Path):
    manifest = json.loads(verified_bytes(directory, "manifest.json", MANIFEST))
    if manifest["status"] != "PHASE_05C_FROZEN" or manifest["role"] != "RESEARCH_ONLY":
        raise ValueError("unsupported manifest")
    digest = manifest["files"]["ensemble.json"]
    config = json.loads(verified_bytes(directory, "ensemble.json", digest))
    if (
        config["features"] != list(F1_NO_IAT)
        or config["role"] != "RESEARCH_ONLY"
        or config["primary"] != "A"
        or config["primary_budget"] != "0.001"
        or config["sequence"]["length"] != 16
        or config["points"]["A"]["0.001"]["threshold"] != THRESHOLD
        or config["backend"]
        != "CPU RF, CUDA XGB with host input, CUDA LSTM batch <= 512"
    ):
        raise ValueError("incompatible bundle")
    hashes = {name: config["artifacts"][name] for name in FILES}
    blobs = {
        name: verified_bytes(root, name, digest) for name, digest in hashes.items()
    }
    return hashes, io.BytesIO(blobs[RF]), bytearray(blobs[XGB])
