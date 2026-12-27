"""Local LSTM inference worker for the pre-existing PyTorch environment."""

import io
import json
import sys
from pathlib import Path

import numpy as np
import torch

from .lstm_fixed import LOG_COLS, Model, preprocess
from .native_ensemble import F1_NO_IAT


def main():
    root, device, protocol_hash, *digests = sys.argv[1:]
    torch.set_num_threads(4)
    torch.use_deterministic_algorithms(True)
    torch.backends.cudnn.benchmark = False
    models = {}
    for length in ((16,) if digests else (1, 16)):
        folder = Path(root) / f"lstm_l{length}"
        weights = folder / "final.pt"
        normalisation = folder / "normalisation.npz"
        if digests:
            from ..shadow_bundle import verified_bytes

            if device != "cuda" or not torch.cuda.is_available():
                raise RuntimeError("CUDA required")
            weights = io.BytesIO(verified_bytes(folder, weights.name, digests[0]))
            normalisation = io.BytesIO(verified_bytes(folder, normalisation.name, digests[1]))
        checkpoint = torch.load(weights, map_location=device, weights_only=True)
        if (
            checkpoint["feature_order"] != list(F1_NO_IAT)
            or checkpoint["length"] != length
            or checkpoint["epoch"] != 20
            or checkpoint["protocol_sha256"] != protocol_hash
        ):
            raise ValueError("incompatible LSTM checkpoint")
        state = np.load(normalisation)
        mean, std = state["mean"], state["std"]
        if (
            mean.shape != (19,)
            or std.shape != (19,)
            or mean.dtype != np.float32
            or std.dtype != np.float32
            or tuple(state["log_columns"]) != LOG_COLS
            or not np.isfinite(mean).all()
            or not np.isfinite(std).all()
            or (std <= 0).any()
        ):
            raise ValueError("incompatible LSTM normalisation")
        model = Model().to(device).eval()
        model.load_state_dict(checkpoint["state_dict"])
        models[length] = (model, mean, std)
    print(
        json.dumps(
            {"torch": torch.__version__, "numpy": np.__version__, "device": device}
        ),
        flush=True,
    )
    inp, out = sys.stdin.buffer, sys.stdout.buffer
    with torch.inference_mode():
        for header in inp:
            length, n = map(int, header.split())
            if not 0 < n <= 512 or length not in models:
                raise ValueError("invalid batch")
            lengths = np.frombuffer(inp.read(8 * n), "<i8").copy()
            x = np.frombuffer(inp.read(4 * n * length * 19), "<f4").reshape(
                n, length, 19
            )
            model, mean, std = models[length]
            x = preprocess(x, mean, std)
            x[np.arange(length)[None, :] >= lengths[:, None]] = 0
            value = model(
                torch.from_numpy(x).to(device), torch.from_numpy(lengths).to(device)
            )
            out.write(torch.sigmoid(value).cpu().numpy().astype("<f4").tobytes())
            out.flush()


if __name__ == "__main__":
    main()
