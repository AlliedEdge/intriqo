#!/usr/bin/env python3
"""Synthetic local-only Phase 7 measurements. No production performance claims."""

import argparse
import json
import statistics
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "control-plane/src"))
from intriqo.policy.contracts import Policy, Rule  # noqa: E402
from intriqo.policy.engine import Facts, evaluate  # noqa: E402
from intriqo.schemas.response_rules import build_report  # noqa: E402


def summary(values):
    ordered = sorted(values)
    return {
        "samples": len(values),
        "median_ms": statistics.median(values) * 1000,
        "p95_ms": ordered[min(len(ordered) - 1, int(len(ordered) * 0.95))] * 1000,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--pipeline-benchmark", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    now = datetime.now(UTC)
    event = {
        "evidence_ref": "ev:v1:cp:event:benchmark",
        "attributes": {
            "event_id": "benchmark",
            "event_type": "UNKNOWN",
            "timestamp": now.isoformat(),
            "source_address": "192.0.2.10",
            "destination_address": "198.51.100.20",
        },
    }
    action = build_report(
        "benchmark",
        {"incident_id": "benchmark", "status": "OPEN", "severity": "LOW"},
        [event],
        [],
        now.isoformat(),
        "NOT_PERFORMED_DISABLED",
    )["actions"][0]
    policy = Policy(
        version="benchmark",
        valid_from=(now - timedelta(minutes=1)).isoformat(),
        valid_until=(now + timedelta(minutes=1)).isoformat(),
        rules=[Rule(rule_id="deny", actions=["REVIEW_INCIDENT"], effect="DENY")],
    )
    values = []
    for _ in range(1000):
        start = time.perf_counter()
        result = evaluate(action, policy, Facts(), now)
        values.append(time.perf_counter() - start)
        assert result.decision == "DENY" and not result.execution_permitted
    pipeline = []
    for _ in range(5):
        run = subprocess.run(
            [str(args.pipeline_benchmark)],
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
        )
        pipeline.append(
            {k: float(v) for k, v in (pair.split("=") for pair in run.stdout.split())}
        )
    result = {
        "scope": "synthetic in-process resolver and existing parsed-packet pipeline microbenchmark; excludes DB/network/LLM/capture",
        "policy": summary(values),
        "pipeline": pipeline,
    }
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
