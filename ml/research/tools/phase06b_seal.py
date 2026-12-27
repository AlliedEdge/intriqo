"""Create a write-once artifact manifest for reviewed results."""

from pathlib import Path
import json
from datetime import datetime, timezone
from intriqo_ml.research.unsw_heldout_score import ROOT, read, verify, sha

r = ROOT / "phase_06b"
audit = read(r / "consumption_addendum.json")
receipt = read(verify(r / "consumption.json", audit["consumption_sha256"]))
verify(r / "checked_metrics/summary.json", audit["verified_summary_sha256"])
pred = read(
    verify(r / "predictions_manifest.json", receipt["predictions_manifest_sha256"])
)
for x in pred["shards"]:
    verify(r / x["file"], x["sha256"])
assert (
    sha(Path("src/intriqo_ml/research/unsw_heldout_score.py"))
    == read(r / "started.json")["scorer_sha256"]
)
assert len(list((r / "verified_figures").glob("*.pdf"))) == 8
assert len(list((r / "verified_figures").glob("*.png"))) == 8
assert len(list((r / "checked_metrics/curves").glob("*.parquet"))) == 11
assert len(read(r / "verified_figures/captions.json")) == 8
assert "38 passed" in (r / "tests_final.log").read_text()
paths = [
    *r.glob("shard_*/*"),
    *r.glob("*.json"),
    *r.glob("*.jsonl"),
    *r.glob("*.log"),
    *r.glob("verified_figures/*"),
    *r.rglob("checked_metrics/*.csv"),
    r / "checked_metrics/summary.json",
    *r.glob("checked_metrics/curves/*.parquet"),
]
sources = [
    *Path("research/tools").glob("phase06b_*.py"),
    *Path("src/intriqo_ml/research").glob("unsw_heldout_*.py"),
    Path("src/intriqo_ml/research/heldout_cuml_worker.py"),
    Path("src/intriqo_ml/research/benchmark_operating.py"),
    Path("src/intriqo_ml/research/native_ensemble.py"),
    Path("src/intriqo_ml/research/ensemble_lstm_worker.py"),
    Path("src/intriqo_ml/research/ensemble_runtime.py"),
    Path("tests/unit/test_unsw_heldout_metrics.py"),
]
reports = [
    Path("research") / (f + ".md")
    for f in [
        "PHASE_06B_HANDOFF",
        "ATTACK_FAMILY_EVALUATION_REPORT",
        "NATIVE_HELDOUT_EVALUATION_REPORT",
        "TEMPORAL_MODEL_EVALUATION_REPORT",
        "ENSEMBLE_COMPARISON_REPORT",
    ]
]
result = {
    "status": "VERIFIED_CONSUMED",
    "official_metrics": "checked_metrics",
    "official_figures": "verified_figures",
    "consumed_receipt": sha(r / "consumption.json"),
    "saved_score_audit": sha(r / "consumption_addendum.json"),
    "verified_utc": datetime.now(timezone.utc).isoformat(),
    "prediction_passes": pred["attempts"],
    "hashes": {
        str(p.relative_to(r)): sha(p)
        for p in sorted(paths)
        if p.is_file() and p.name != "artifact_manifest.json"
    },
    "source_and_reports_sha256": {str(p): sha(p) for p in sorted(sources + reports)},
}
with (r / "artifact_manifest.json").open("x") as stream:
    json.dump(result, stream, indent=2, sort_keys=True)
for p in [r / k for k in result["hashes"]] + [r / "artifact_manifest.json"]:
    p.chmod(0o444)
print(
    len(result["hashes"]),
    len(result["source_and_reports_sha256"]),
    sha(r / "artifact_manifest.json"),
)
