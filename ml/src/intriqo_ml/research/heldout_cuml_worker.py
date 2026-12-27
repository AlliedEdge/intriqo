"""Local binary batch protocol in the qualified cuML environment."""

import json
import sys

import cuml
import numpy as np

from .unsw_native_fit_v3 import load_model, scores


def main():
    from pathlib import Path

    model = load_model("cuml_cuda", Path(sys.argv[1]))
    if model.n_features_in_ != 19 or list(model.classes_) != [0, 1]:
        raise ValueError("cuML feature width or binary class order differs")
    print(json.dumps({"cuml": cuml.__version__, "numpy": np.__version__}), flush=True)
    inp, out = sys.stdin.buffer, sys.stdout.buffer
    for header in inp:
        count = int(header)
        if not 0 < count <= 512:
            raise ValueError("invalid cuML batch size")
        data = np.frombuffer(inp.read(4 * 19 * count), "<f4").reshape(count, 19).copy()
        out.write(scores(model, data).astype("<f4", copy=False).tobytes())
        out.flush()


if __name__ == "__main__":
    main()
