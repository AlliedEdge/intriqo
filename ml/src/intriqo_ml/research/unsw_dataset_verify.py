"""Independent materialized-table integrity check for the native stage corpus."""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq

from .dataset_qualification import read_json, stream_digest, write_json


def verify(root: Path, output: Path) -> dict:
    if output.exists():
        raise FileExistsError(output)
    source = read_json(root / "dataset_report.json")
    count = source["native_observations"]
    expected = None
    tables = {}
    for name, declared in source["tables"].items():
        path = root / name
        sha = stream_digest(path, "sha256")
        if sha != declared["sha256"]:
            raise ValueError(f"content fingerprint mismatch: {name}")
        table = pq.read_table(path)
        ids = table.column("observation_id").to_pylist()
        if name != "exclusions.parquet":
            if len(ids) != count:
                raise ValueError(f"observation count mismatch: {name}")
            if expected is None:
                expected = ids
                if len(set(ids)) != len(ids):
                    raise ValueError("duplicate observation identity")
            elif ids != expected:
                raise ValueError(f"observation join/order mismatch: {name}")
        elif not set(ids).issubset(set(expected)):
            raise ValueError("exclusion identity absent from native observations")
        if name.startswith("features_"):
            dimensions = {"features_f0_no_iat.parquet": 8,
                "features_f1_no_iat.parquet": 19,
                "features_f0_v2.parquet": 9,
                "features_f1_v2.parquet": 20}
            if len(table.column_names) != dimensions[name] + 1:
                raise ValueError(f"feature dimension mismatch: {name}")
            if any(table.schema.field(i).type != pa.float64()
                   for i in range(1, len(table.schema))):
                raise ValueError(f"non-numeric predictor column: {name}")
            if any(not math.isfinite(value) for column in table.columns[1:]
                   for chunk in column.chunks for value in chunk.to_pylist()):
                raise ValueError(f"non-finite predictor: {name}")
        tables[name] = {"rows": len(ids), "sha256": sha}
    labels = pq.read_table(root / "labels.parquet").to_pydict()
    targets = labels["binary_target"]
    eligible = labels["eligible"]
    partitions = labels["partition"]
    if (any(t not in (None, 0, 1) for t in targets) or
        any((t is None) != (not e) for t, e in zip(targets, eligible)) or
        any(p != ("training_candidate" if e else None)
            for p, e in zip(partitions, eligible))):
        raise ValueError("label/eligibility/partition vocabulary mismatch")
    counts = {str(k): sum(e and t == k for t, e in zip(targets, eligible))
              for k in (0, 1)}
    if counts != source["eligible_binary_counts"]:
        raise ValueError("eligible class count mismatch")
    result = {"status": "VALID_TABLE_JOINS_AND_VALUES",
        "native_observations": count, "eligible_binary_counts": counts,
        "predictor_identity_fields_excluded": True,
        "model_selection_rows": 0, "development_diagnostic_rows": 0,
        "tables": tables}
    write_json(output, result)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = verify(args.root, args.output)
    print(json.dumps({"status": result["status"],
        "native_observations": result["native_observations"]}, sort_keys=True))


if __name__ == "__main__":
    main()
