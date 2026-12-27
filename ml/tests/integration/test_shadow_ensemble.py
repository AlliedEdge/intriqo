"""Optional accelerator check using only the engine's generated 13-packet capture."""

import json
import os
import subprocess
import sys
from pathlib import Path

import numpy as np
import pytest

from intriqo_ml.ml_worker import main
from intriqo_ml.shadow_bundle import MANIFEST, THRESHOLD, RF, FILES, load_bundle
from intriqo_ml.shadow_worker import adapt


@pytest.mark.skipif(
    "INTRIQO_SHADOW_TEST_ROOT" not in os.environ,
    reason="requires local Phase 5C tree and CUDA",
)
def test_native_advisory_path(tmp_path):
    root = Path(os.environ["INTRIQO_SHADOW_TEST_ROOT"])
    bundle = root / "phase_05c/verified"
    repo = Path(__file__).resolve().parents[3]
    engine = Path(
        os.getenv(
            "INTRIQO_ENGINE_BINARY", repo / "build/flow-release/engine/intriqo-engine"
        )
    )
    staging = tmp_path / "staging"
    staging.mkdir()
    capture = staging / "synthetic.pcap"
    subprocess.run(
        [
            sys.executable,
            str(repo / "engine/tests/fixtures/flow_feature_fixture.py"),
            str(capture),
        ],
        check=True,
    )
    streams = []
    for version in ("v1", "v2"):
        path = staging / f"{version}.jsonl"
        subprocess.run(
            [
                str(engine),
                "--pcap",
                str(capture),
                "--flow-idle-timeout",
                "1",
                "--feature-schema",
                f"flow_features.{version}",
                "--feature-output",
                str(path),
                "--output",
                str(staging / f"{version}.events"),
            ],
            check=True,
        )
        streams.append([adapt(raw) for raw in path.read_bytes().splitlines()])
    assert len(streams[0]) == len(streams[1]) == 5
    for (first, x), (last, y) in zip(*streams):
        assert first.flow_id == last.flow_id
        np.testing.assert_array_equal(x, y)

    out = tmp_path / "advisory.jsonl"
    args = [
        str(path),
        "--output",
        str(out),
        "--ledger",
        str(tmp_path / "shadow.db"),
        "--shadow-ensemble",
        "--bundle",
        str(bundle),
        "--artifact-root",
        str(root),
        "--torch-python",
        os.environ["INTRIQO_SHADOW_TEST_TORCH"],
    ]
    assert main(args) == 0
    rows = list(map(json.loads, out.read_text().splitlines()))
    assert len(rows) == 5
    for row in rows:
        assert row["valid"] and row["shadow"] and row["manifest_sha256"] == MANIFEST
        assert row["threshold"] == THRESHOLD
        values = np.array(list(row["scores"].values()), np.float32)
        assert len(values) == 3
        assert float(values.mean(dtype="d").astype("f")) == row["combined"]
        assert row["decision"] == (row["combined"] >= THRESHOLD)

    # Corrupt a private copy. The anchored manifest and original files stay read-only.
    local = tmp_path / "local"
    for name in FILES:
        item = local / name
        item.parent.mkdir(parents=True, exist_ok=True)
        item.write_bytes((root / name).read_bytes())
    with (local / RF).open("ab") as item:
        item.write(b"tamper")
    with pytest.raises(ValueError, match="digest"):
        load_bundle(bundle, local)
