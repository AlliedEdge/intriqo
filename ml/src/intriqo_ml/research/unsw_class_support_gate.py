"""Record the predeclared Phase 4C selection-support gate without diagnostic labels."""

from __future__ import annotations

import argparse
from decimal import Decimal
import json
from pathlib import Path
import sqlite3

from .dataset_qualification import read_json, stream_digest, write_json

NS = 1_000_000_000


def _ns(value: float) -> int:
    return int(Decimal(str(value)) * NS)


def _selection_source_counts(connection: sqlite3.Connection, cut1: float,
                             cut2: float) -> dict[str, int]:
    start = _ns(cut1) + 120 * NS
    end = _ns(cut2) - 120 * NS
    rows = connection.execute("SELECT label,COUNT(*) FROM annotations "
        "WHERE kind='source' AND start_ns>? AND end_ns<? GROUP BY label",
        (start, end)).fetchall()
    return {str(label): count for label, count in rows}


def gate(index_path: Path, prefix20_scan: Path, prefix31_manifest: Path,
         partition_report: Path, output: Path) -> dict:
    if output.exists():
        raise FileExistsError(output)
    twenty = read_json(prefix20_scan)
    thirtyone = read_json(prefix31_manifest)
    partition = read_json(partition_report)
    if (twenty["status"] != "COMPLETE_STRUCTURAL_SCAN" or
        thirtyone["status"] != "COMPLETE_STRUCTURAL_SCAN" or
        partition["status"] != "PREFIX31_PARTITIONS_FROZEN_AND_ISOLATED"):
        raise ValueError("unqualified source/partition receipts")
    connection = sqlite3.connect(f"file:{index_path}?mode=ro", uri=True)
    try:
        short = _selection_source_counts(connection,
            twenty["chunks"][11]["last_timestamp_epoch"],
            twenty["chunks"][15]["last_timestamp_epoch"])
        long = _selection_source_counts(connection,
            thirtyone["chunks"][19]["last_timestamp_epoch"],
            thirtyone["chunks"][24]["last_timestamp_epoch"])
    finally:
        connection.close()
    actual = partition["train_and_selection_class_counts"]
    status = ("PASS_NATIVE_SELECTION_TWO_CLASSES" if actual.get("model_selection:0", 0) > 0
              and actual.get("model_selection:1", 0) > 0
              and actual.get("training:0", 0) > 0 and actual.get("training:1", 0) > 0
              else "BLOCKED_SELECTION_LACKS_ATTACK_CLASS")
    result = {"status": status,
        "frozen_prefix31_native_train_and_selection_classes": actual,
        "frozen_prefix31_eligible_diagnostic_row_count_without_class_inspection":
            partition["eligible_partition_counts"].get("development_diagnostic", 0),
        "frozen_prefix31_original_source_selection_counts": long,
        "predeclared_prefix20_original_source_selection_counts": short,
        "source_annotation_query": "Original source rows wholly within each selection interval after 120-second cut embargo; no GT, family or diagnostic query",
        "selection_fpr_threshold_or_ap_undefined_without_positives": status.startswith("BLOCKED"),
        "model_fits_authorized": status.startswith("PASS"),
        "index_sha256": stream_digest(index_path, "sha256"),
        "prefix20_scan_sha256": stream_digest(prefix20_scan, "sha256"),
        "prefix31_manifest_sha256": stream_digest(prefix31_manifest, "sha256"),
        "partition_report_sha256": stream_digest(partition_report, "sha256"),
        "diagnostic_labels_or_scores_analyzed": False}
    write_json(output, result)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("index", "prefix20-scan", "prefix31-manifest", "partition-report", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    result = gate(args.index, args.prefix20_scan, args.prefix31_manifest,
                  args.partition_report, args.output)
    print(json.dumps({k: result[k] for k in ("status",
        "frozen_prefix31_native_train_and_selection_classes",
        "frozen_prefix31_original_source_selection_counts",
        "predeclared_prefix20_original_source_selection_counts")}, sort_keys=True))


if __name__ == "__main__":
    main()
