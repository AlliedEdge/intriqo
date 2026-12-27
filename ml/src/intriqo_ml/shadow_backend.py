"""One supervised Phase 5C backend and its private bounded request protocol."""

import base64
import json
import os
import select
import signal
import subprocess
import sys
import time
from pathlib import Path

import numpy as np

from .research.native_ensemble import fuse
from .shadow_bundle import THRESHOLD


class Backend:
    """Single outstanding request. The process group includes the Torch child."""

    def __init__(self, bundle, root, interpreter, timeout):
        self.command = [
            sys.executable,
            "-m",
            "intriqo_ml.shadow_backend",
            str(bundle),
            str(root),
            str(interpreter),
        ]
        self.timeout = timeout
        self.process = None
        self.stop = None

    def receive(self, limit=4096, request=b""):
        pipe = self.process.stdout
        deadline = time.monotonic() + self.timeout
        sent = 0
        output = bytearray()
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or (self.stop and self.stop.is_set()):
                raise TimeoutError
            writable = [self.process.stdin] if sent < len(request) else []
            read, write, _ = select.select([pipe], writable, [], min(0.1, remaining))
            if write:
                sent += os.write(
                    self.process.stdin.fileno(), request[sent : sent + 4096]
                )
            if read:
                data = os.read(pipe.fileno(), min(65536, limit - len(output)))
                if not data:
                    raise EOFError
                output.extend(data)
                if len(output) >= limit:
                    raise ValueError("oversize response")
                if output.endswith(b"\n"):
                    return json.loads(output)

    def start(self):
        self.process = subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={
                k: v
                for k, v in os.environ.items()
                if not k.startswith("INTRIQO_CONTROL_PLANE_")
            },
            start_new_session=True,
            bufsize=0,
        )
        reply = self.receive()
        if reply != "ready":
            cause = reply.get("unavailable") if isinstance(reply, dict) else "protocol"
            print(json.dumps(dict(state="UNAVAILABLE", failure=cause)), file=sys.stderr)
            raise RuntimeError("backend rejected bundle")

    def heartbeat(self):
        if self.receive(request=b"health\n") != "ready":
            raise RuntimeError("backend unhealthy")

    def predict(self, window, length):
        return self.predict_batch([(window, length)])[0]

    def predict_batch(self, requests):
        if not 1 <= len(requests) <= 512:
            raise ValueError("invalid batch size")
        windows, lengths = zip(*requests)
        raw = (
            np.asarray(lengths, "<i8").tobytes()
            + np.stack(windows).astype("<f4", copy=False).tobytes()
        )
        result = self.receive(512 * len(requests), base64.b64encode(raw) + b"\n")
        if len(result) != len(requests) or any(
            row.keys() != {"scores", "combined", "decision"} for row in result
        ):
            raise ValueError("invalid response")
        return result

    def close(self):
        if self.process is None:
            return
        process, self.process = self.process, None
        process.stdin.close()
        # EOF normally lets the parent reap its Torch child. Escalate for a
        # stalled call or an exited parent with a surviving descendant.
        try:
            process.wait(timeout=1)
        except subprocess.TimeoutExpired:
            pass
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait(timeout=5)
        process.stdout.close()


def check_cuda(model):
    config = json.loads(model.get_booster().save_config())
    if not config["learner"]["generic_param"]["device"].startswith("cuda:"):
        raise RuntimeError("XGBoost CUDA unavailable")


def predict(models, windows, lengths):
    features = windows[np.arange(len(lengths)), lengths - 1]
    scores = models.predict("A", features, windows, lengths)
    check_cuda(models.xgb)
    combined = fuse("A", scores)
    return [
        dict(
            scores={key: float(column[i]) for key, column in scores.items()},
            combined=float(value),
            decision=bool(value >= np.float32(THRESHOLD)),
        )
        for i, value in enumerate(combined)
    ]


def load_models(bundle, root, interpreter):
    from importlib.metadata import version

    from .research.ensemble_runtime import Constituents

    for name, expected in (
        ("scikit-learn", "1.9.0"),
        ("xgboost", "3.1.2"),
        ("numpy", "2.2.6"),
    ):
        if version(name) != expected:
            raise RuntimeError("incompatible tree environment")
    models = Constituents(root, {}, "cuda", primary=(bundle, interpreter))
    try:
        if models.environment != dict(
            torch="2.14.1+cu130", numpy="2.3.5", device="cuda"
        ):
            raise RuntimeError("incompatible recurrent environment")
        # Force lazy initialisation and check the effective device before readiness.
        predict(models, np.zeros((1, 16, 19), np.float32), np.ones(1, np.int64))
        return models
    except BaseException:
        models.close()
        raise


def serve():
    try:
        models = load_models(*map(Path, sys.argv[1:]))
    except Exception as exc:
        print(json.dumps({"unavailable": type(exc).__name__}), flush=True)
        return
    with models:
        print(json.dumps("ready"), flush=True)
        for raw in sys.stdin.buffer:
            if raw == b"health\n":
                if models.worker.poll() is not None:
                    return
                print(json.dumps("ready"), flush=True)
                continue
            data = base64.b64decode(raw.rstrip(), validate=True)
            batch, remainder = divmod(len(data), 8 + 16 * 19 * 4)
            if remainder or not 1 <= batch <= 512:
                raise ValueError("invalid batch")
            lengths = np.frombuffer(data, "<i8", count=batch)
            windows = np.frombuffer(data, "<f4", offset=8 * batch).reshape(
                batch, 16, 19
            )
            if np.any(lengths < 1) or np.any(lengths > 16):
                raise ValueError("invalid lengths")
            print(
                json.dumps(predict(models, windows, lengths), allow_nan=False),
                flush=True,
            )


if __name__ == "__main__":
    serve()
