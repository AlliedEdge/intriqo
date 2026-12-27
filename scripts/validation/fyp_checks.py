"""Optional research acceptance checks against the existing disposable stack."""

import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def check_demo(
    args,
    out,
    base,
    url,
    client,
    run,
    launch,
    stop,
    shadow_token,
    reviewer_token,
    finding,
):
    def post(path, payload=None, **kwargs):
        response = client.post("/api/v1" + path, json=payload, **kwargs)
        response.raise_for_status()
        return response.json()

    # Configure a narrowly scoped review policy in the test database only.
    now = datetime.now(timezone.utc)
    post(
        "/policies/versions",
        {
            "version": "fyp-review",
            "valid_from": (now - timedelta(minutes=2)).isoformat(),
            "valid_until": (now + timedelta(hours=1)).isoformat(),
            "rules": [
                {
                    "rule_id": "review-incident",
                    "actions": ["REVIEW_INCIDENT"],
                    "effect": "HUMAN_APPROVAL",
                    "require_reversible": False,
                    "require_corroboration": False,
                    "max_evidence_age_seconds": 3600,
                    "max_security_risk": "HIGH",
                    "reviewer_role": "ADMIN",
                }
            ] + ([{
                "rule_id": "sandbox-summary",
                "actions": ["EXPORT_INCIDENT_SUMMARY"],
                "effect": "HUMAN_APPROVAL",
                "require_reversible": False,
                "require_corroboration": False,
                "max_evidence_age_seconds": 3600,
                "reviewer_role": "ADMIN",
            }] if args.sandbox_execution else []),
        },
    )
    post("/policies/activation", {"version": "fyp-review", "expected_generation": 0})
    evaluated = post(f"/policies/findings/{finding}/evaluate")
    decision = evaluated["items"][0]
    assert decision["result"]["decision"] == "DENY", decision
    assert "CAPABILITY_UNSUPPORTED" in decision["result"]["reasons"]
    path = "/policies/decisions/" + decision["decision_id"]
    pending = post(path + "/approval")
    assert pending["status"] == "PENDING"
    hashes = {
        name: pending[name]
        for name in ("action_request_hash", "policy_hash", "context_hash")
    }
    review_path = "/policies/approvals/" + pending["approval_id"] + "/review"
    body = {**hashes, "choice": "APPROVE"}
    denied = client.post("/api/v1" + review_path, json=body)
    assert denied.status_code == 403, denied.status_code
    reviewed = post(
        review_path, body, headers={"Authorization": f"Bearer {reviewer_token}"}
    )
    assert reviewed["status"] == "APPROVED" and reviewed["execution_permitted"] is False
    assert post(path + "/validate")["result"]["decision"] == "DENY"

    child_env = {k: v for k, v in base.items() if k in {"PATH", "LANG", "LC_ALL", "TZ"}}
    advisory = check_advisories(args, out, child_env, url, client, run, shadow_token) if shadow_token else {}
    pending_sandbox = None
    sandbox_request = None
    if args.sandbox_execution:
        eligible = [d for d in evaluated["items"] if d["result"]["decision"] == "HUMAN_APPROVAL"]
        assert len(eligible) == 1, evaluated
        decision, = eligible
        pending_sandbox = post(f"/policies/decisions/{decision['decision_id']}/approval")
        sandbox_request = {
            key: pending_sandbox[key]
            for key in ("decision_hash", "action_request_hash", "policy_hash", "context_hash", "approval_id")
        }
        sandbox_request["parameters"] = {
            "incident_id": pending_sandbox["incident_id"], "profile": "redacted_summary.v1",
        }
        execution_path = f"/sandbox/decisions/{decision['decision_id']}/execute"
        blocked = client.post("/api/v1" + execution_path, json=sandbox_request)
        assert blocked.status_code == 409, blocked.status_code
        queued = client.get("/api/v1/policies/approvals").json()["items"]
        assert any(row["approval_id"] == pending_sandbox["approval_id"] for row in queued)

    dashboard = False
    if args.dashboard_port:
        local_url = f"http://127.0.0.1:{args.dashboard_port}"
        vite = launch(
            "dashboard",
            [
                ROOT / "frontend/dashboard/node_modules/.bin/vite",
                ROOT / "frontend/dashboard",
                "--host",
                "127.0.0.1",
                "--port",
                args.dashboard_port,
                "--strictPort",
            ],
            {
                **child_env,
                "INTRIQO_API_PROXY_TARGET": url,
                "VITE_API_BASE_URL": "/api/v1",
            },
        )
        try:
            import httpx

            for _ in range(100):
                try:
                    if httpx.get(local_url, timeout=1).status_code == 200:
                        break
                except httpx.RequestError:
                    pass
                assert vite.poll() is None, "Vite exited before readiness"
                time.sleep(0.1)
            else:
                raise RuntimeError("Dashboard did not become ready")
            run(
                [
                    "node",
                    ROOT / "scripts/validation/fyp_browser.cjs",
                    args.playwright_module.resolve(strict=True),
                    args.chrome,
                    local_url,
                    out,
                    finding,
                    "ml" if shadow_token else "",
                ],
                {
                    **child_env,
                    **({"FYP_REVIEWER_TOKEN": reviewer_token} if pending_sandbox else {}),
                    "FYP_BROWSER_TOKEN": client.headers["Authorization"].removeprefix(
                        "Bearer "
                    ),
                },
                "browser.log",
            )
            dashboard = True
        finally:
            stop(vite)

    sandbox = {}
    if pending_sandbox:
        if not dashboard:
            review_body = {
                key: sandbox_request[key]
                for key in ("decision_hash", "action_request_hash", "policy_hash", "context_hash")
            }
            reviewed_sandbox = post(
                f"/policies/approvals/{pending_sandbox['approval_id']}/review",
                {**review_body, "choice": "APPROVE"},
                headers={"Authorization": f"Bearer {reviewer_token}"},
            )
            assert reviewed_sandbox["status"] == "APPROVED"
            assert post(execution_path, sandbox_request)["status"] == "SUCCEEDED"
        listed = client.get("/api/v1/policies/approvals", params={"state": "APPROVED"})
        listed.raise_for_status()
        approved, = [
            r for r in listed.json()["items"] if r["approval_id"] == pending_sandbox["approval_id"]
        ]
        execution_id = approved["execution_id"]
        receipt = client.get(f"/api/v1/sandbox/executions/{execution_id}")
        receipt.raise_for_status()
        sandbox = receipt.json()
        assert sandbox["status"] == "SUCCEEDED" and sandbox["revalidated_decision"] == "ALLOW"
        assert sandbox["summary"]["detector"] == "PORT_SCAN"
        replay = post(execution_path, sandbox_request)
        assert replay["replayed"] and replay["execution_id"] == execution_id
        audit = client.get("/api/v1/audit", params={"resource_id": execution_id})
        audit.raise_for_status()
        entry, = audit.json()["items"]
        assert entry["action"] == "SANDBOX_EXECUTION_SUCCEEDED"
        sandbox.update(pending_execution_http=blocked.status_code, replay_verified=True, audit_id=entry["id"])

    review_only = {
        "review": reviewed["status"],
        "self_review_http": denied.status_code,
        "policy_after_review": "DENY",
        "execution_permitted": False,
    }
    return {
        **advisory,
        "dashboard_verified": dashboard,
        **({"sandbox": sandbox, "review_only_control": review_only} if sandbox else review_only),
    }


def check_advisories(args, out, child_env, url, client, run, shadow_token):
    root = args.demo_model_root.resolve(strict=True)
    ml_python = root / "phase_03a/env/bin/python"
    torch_python = root / "phase_03c/torch-cu130-env-v1/bin/python"
    stage = out / "staging"
    stage.mkdir()
    capture = stage / "fixture.pcap"
    features = stage / "flows.jsonl"
    run(
        [ml_python, ROOT / "engine/tests/fixtures/flow_feature_fixture.py", capture],
        child_env,
        "fixture.log",
    )
    run(
        [
            args.engine.resolve(),
            "--pcap",
            capture,
            "--flow-idle-timeout",
            "1",
            "--feature-output",
            features,
            "--feature-schema",
            "flow_features.v2",
            "--output",
            stage / "events.jsonl",
        ],
        child_env,
        "feature-engine.log",
    )
    stats_path = out / "shadow-stats.json"
    run(
        [
            ml_python,
            "-m",
            "intriqo_ml.ml_worker",
            features,
            "--shadow-ensemble",
            "--shadow-rest",
            "--bundle",
            root / "phase_05c/verified",
            "--artifact-root",
            root,
            "--torch-python",
            torch_python,
            "--ledger",
            out / "shadow.sqlite",
            "--stats",
            stats_path,
            "--status-file",
            out / "shadow-status.json",
            "--output",
            out / "shadow.jsonl",
        ],
        {
            **child_env,
            "PYTHONPATH": str(ROOT / "ml/src"),
            "INTRIQO_CONTROL_PLANE_URL": url,
            "INTRIQO_CONTROL_PLANE_TOKEN": shadow_token,
            "OPENBLAS_NUM_THREADS": "1",
            "OMP_NUM_THREADS": "4",
        },
        "shadow.log",
    )
    counts = json.loads(stats_path.read_text())
    listing = client.get("/api/v1/events", params={"event_type": "ML_CLASSIFICATION"})
    listing.raise_for_status()
    rows = listing.json()["items"]
    assert len(rows) == counts["delivery_delivered"] == 5, counts
    assert all(
        row["details"]["valid"]
        and row["details"]["role"] == "RESEARCH_ONLY"
        and not row["linked_incident_ids"]
        and not row["linked_task_ids"]
        for row in rows
    )
    for resource, expected in (("events", 1), ("incidents", 1), ("agent-tasks", 4)):
        response = client.get("/api/v1/" + resource)
        response.raise_for_status()
        assert response.json()["total"] == expected, resource

    return {
        "feature_rows": len(features.read_bytes().splitlines()),
        "classification_rows": len(rows),
        "delivery": counts,
    }
