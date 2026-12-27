#!/usr/bin/env python3
"""Isolated acceptance with real C++, HTTP, PostgreSQL and four workers.

Requires an explicitly disposable loopback PostgreSQL cluster with a test owner.
Creates a unique database/login, migrates only that database, and removes both
on exit. The optional FYP check adds the supervised research model and browser.
Run using the Control Plane virtualenv. LLM reasoning and enforcement stay off.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import secrets
import signal
import subprocess
import sys
import time
import uuid
from pathlib import Path

import httpx
import psycopg2
from psycopg2 import sql

ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-postgres-port", required=True, type=int)
    parser.add_argument("--postgres-user", required=True)
    parser.add_argument("--api-port", required=True, type=int)
    parser.add_argument("--engine", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--restart", action="store_true")
    parser.add_argument("--production", action="store_true")
    parser.add_argument("--demo-model-root", type=Path, help="local frozen research tree")
    parser.add_argument("--sandbox-execution", action="store_true", help="exercise a redacted sandbox report")
    parser.add_argument("--dashboard-port", type=int)
    parser.add_argument("--playwright-module", type=Path, help="existing local playwright-core package")
    parser.add_argument("--chrome", type=Path, default=Path("/usr/bin/google-chrome"))
    args = parser.parse_args()
    if bool(args.dashboard_port) != bool(args.playwright_module):
        parser.error("--dashboard-port and --playwright-module are required together")
    if args.dashboard_port and not (args.demo_model_root or args.sandbox_execution):
        parser.error("--dashboard-port requires --demo-model-root or --sandbox-execution")
    out = args.output_dir.resolve()
    out.mkdir(parents=True, exist_ok=False)
    suffix = uuid.uuid4().hex[:12]
    database, role = "intriqo_acceptance_" + suffix, "intriqo_acceptance_" + suffix
    port = args.disposable_postgres_port
    url = f"http://127.0.0.1:{args.api_port}"
    pg = psycopg2.connect(
        host="127.0.0.1", port=port, user=args.postgres_user, dbname="postgres"
    )
    pg.autocommit = True
    base = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("INTRIQO_")
        and k
        not in {"DATABASE_URL", "TEST_DATABASE_URL", "JWT_SECRET_KEY", "RESEND_API_KEY"}
    }
    subjects = ["acceptance-inv", "acceptance-ti", "acceptance-cor", "acceptance-res"]
    base.update(
        APP_ENV="test",
        JWT_SECRET_KEY=secrets.token_urlsafe(48),
        REQUIRE_EMAIL_VERIFICATION="false",
        RESEND_API_KEY="",
        PYTHONPATH=str(ROOT / "control-plane/src"),
        DATABASE_URL=f"postgresql+asyncpg://{args.postgres_user}@127.0.0.1:{port}/{database}",
        AUTO_SPECIALIST_WORKFLOW="true",
        WORKFLOW_RECONCILE_SECONDS="0.2",
        AGENT_TASK_LEASE_SECONDS="3",
        INVESTIGATION_AGENT_ACTORS=json.dumps(subjects[:1]),
        THREAT_INTEL_AGENT_ACTORS=json.dumps(subjects[1:2]),
        CORRELATION_AGENT_ACTORS=json.dumps(subjects[2:3]),
        RESPONSE_AGENT_ACTORS=json.dumps(subjects[3:]),
        EVENT_INGESTION_ACTORS='["acceptance-engine"]',
        TRUSTED_EVENT_INGESTION_ACTORS='["acceptance-engine"]',
        POLICY_EVALUATE_ON_SUBMISSION="true",
        SANDBOX_EXECUTION_ENABLED=str(args.sandbox_execution).lower(),
    )
    if args.demo_model_root:
        base["EVENT_INGESTION_ACTORS"] = '["acceptance-engine","acceptance-shadow"]'
        base["ML_CLASSIFICATION_ACTORS"] = '["acceptance-shadow"]'
    else:
        base["ML_CLASSIFICATION_ACTORS"] = "[]"
    os.environ.update(base)
    sys.path.insert(0, str(ROOT / "control-plane/src"))
    from intriqo.auth.tokens import create_access_token
    from intriqo.db.models.user import User
    from intriqo.db.session import get_engine, get_session_factory

    processes, logs, result = [], [], {"restart_requested": args.restart}
    created_db = created_role = False
    client = None

    def launch(name, command, env):
        log = (out / (name + ".log")).open("w")
        logs.append(log)
        process = subprocess.Popen(
            list(map(str, command)),
            cwd=out,
            env=env,
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        processes.append(process)
        return process

    def stop(process):
        if process.poll() is None:
            process.send_signal(signal.SIGCONT)
            process.terminate()
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)

    def run(command, env, log):
        with (out / log).open("w") as output:
            subprocess.run(
                list(map(str, command)),
                cwd=ROOT,
                env=env,
                stdout=output,
                stderr=subprocess.STDOUT,
                check=True,
                timeout=60,
            )

    def get(path):
        response = client.get("/api/v1" + path)
        response.raise_for_status()
        return response.json()

    def ready():
        for _ in range(150):
            try:
                if client.get("/ready").status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            time.sleep(0.1)
        raise AssertionError("API did not become ready")

    try:
        with pg.cursor() as c:
            c.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(database)))
            created_db = True
        run(
            [
                sys.executable,
                "-m",
                "alembic",
                "-c",
                ROOT / "control-plane/alembic.ini",
                "upgrade",
                "head",
            ],
            base,
            "migration.log",
        )
        with psycopg2.connect(
            host="127.0.0.1", port=port, user=args.postgres_user, dbname=database
        ) as conn:
            with conn.cursor() as c:
                c.execute(
                    (ROOT / "infrastructure/postgres/runtime-role.sql").read_text()
                )
                c.execute(
                    sql.SQL("CREATE ROLE {} LOGIN IN ROLE intriqo_runtime").format(
                        sql.Identifier(role)
                    )
                )
                created_role = True
        adminid = str(uuid.uuid4())
        reviewer_id = str(uuid.uuid4())
        ingesters = json.loads(base["EVENT_INGESTION_ACTORS"])
        service_ids = {
            subject: str(uuid.uuid4()) for subject in subjects + ingesters
        }

        async def seed():
            async with get_session_factory()() as db:
                db.add(
                    User(
                        id=adminid,
                        username="acceptance-admin",
                        email="acceptance@example.invalid",
                        hashed_password="disabled-test-login",
                        role="ADMIN",
                        is_active=True,
                    )
                )
                if args.demo_model_root or args.sandbox_execution:
                    db.add(User(
                        id=reviewer_id, username="acceptance-reviewer",
                        email="reviewer@example.invalid", hashed_password="disabled-test-login",
                        role="ADMIN", is_active=True,
                    ))
                for subject, identity_id in service_ids.items():
                    db.add(
                        User(
                            id=identity_id,
                            username=subject,
                            email=subject + "@example.invalid",
                            hashed_password="disabled-test-login",
                            role="AGENT",
                            is_active=True,
                        )
                    )
                await db.commit()
            await get_engine().dispose()

        asyncio.run(seed())
        api_env = {
            **base,
            "DATABASE_URL": f"postgresql+asyncpg://{role}@127.0.0.1:{port}/{database}",
        }
        if args.production:
            api_env.update(
                APP_ENV="production",
                RUNTIME_DATABASE_USER=role,
                PUBLIC_REGISTRATION="false",
                REQUEST_RATE_PER_MINUTE="2000",
                TRUSTED_PROXY_IPS="[]",
            )
        api_command = [
            sys.executable,
            "-m",
            "uvicorn",
            "intriqo.api.app:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(args.api_port),
        ]
        if args.production:
            invalid = launch(
                "rejected-startup",
                api_command,
                {**api_env, "JWT_SECRET_KEY": "CHANGE_ME_IN_PRODUCTION"},
            )
            assert invalid.wait(timeout=15) != 0
            result["insecure_direct_startup_rejected"] = True
            owner = launch(
                "rejected-owner",
                api_command,
                {
                    **api_env,
                    "DATABASE_URL": base["DATABASE_URL"],
                    "RUNTIME_DATABASE_USER": args.postgres_user,
                },
            )
            assert owner.wait(timeout=15) != 0
            result["database_owner_startup_rejected"] = True
        api = launch("api", api_command, api_env)
        client = httpx.Client(
            base_url=url,
            headers={
                "Authorization": "Bearer "
                + create_access_token("acceptance-admin", "ADMIN", {"user_id": adminid})
            },
            timeout=20,
        )
        ready()

        def worker(subject, name=None):
            # Only scoped credentials and runtime settings reach the child.
            env = {
                k: v for k, v in base.items() if k in {"PATH", "LANG", "LC_ALL", "TZ"}
            }
            env.update(
                INTRIQO_AGENT_TOKEN=create_access_token(
                    subject, "AGENT", {"user_id": service_ids[subject]}
                ),
                INTRIQO_CONTROL_PLANE_URL=url,
                INTRIQO_AGENT_HEARTBEAT_SECONDS="0.5",
            )
            return launch(
                name or subject,
                [
                    sys.executable,
                    ROOT / "scripts/run-agent.py",
                    "--poll",
                    "--poll-interval",
                    "0.1",
                ],
                env,
            )

        workers = {s: worker(s) for s in subjects}
        # Deterministic controlled interruption: TI is unavailable while Investigation runs.
        if args.restart:
            workers[subjects[1]].send_signal(signal.SIGSTOP)
        started = time.monotonic()
        run(
            [
                args.engine.resolve(),
                "--synthetic",
                "--synthetic-packets",
                "20",
                *(["--synthetic-start-now"] if args.sandbox_execution else []),
                "--sink",
                "http",
                "--control-plane-url",
                url,
            ],
            {
                **{
                    k: v
                    for k, v in base.items()
                    if k in {"PATH", "LANG", "LC_ALL", "TZ"}
                },
                "INTRIQO_CONTROL_PLANE_TOKEN": create_access_token(
                    "acceptance-engine",
                    "AGENT",
                    {"user_id": service_ids["acceptance-engine"]},
                ),
            },
            "engine.log",
        )
        events = get("/events")["items"]
        assert len(events) == 1
        result["event_id"] = events[0]["event_id"]
        result["incident_id"] = events[0]["linked_incident_ids"][0]
        restarted = False
        for _ in range(400):
            workflow = get("/workflows")["items"][0]
            if (
                args.restart
                and not restarted
                and workflow["stages"][1]["status"] == "READY"
            ):
                # Kill an owned worker, restart API with persisted workflow admission OFF,
                # then restart that worker. Existing workflows must still finish.
                workers[subjects[1]].kill()
                workers[subjects[1]].wait(timeout=5)
                stop(api)
                api_env["AUTO_SPECIALIST_WORKFLOW"] = "false"
                api = launch("api-restart", api_command, api_env)
                ready()
                workers[subjects[1]] = worker(subjects[1], "ti-restarted")
                restarted = True
            if workflow["status"] in {"COMPLETED", "PARTIAL"}:
                break
            assert workflow["status"] == "ACTIVE", workflow
            time.sleep(0.1)
        else:
            raise AssertionError("Automatic workflow did not finish")
        assert not args.restart or restarted
        result["elapsed_seconds"] = time.monotonic() - started
        result["workflow"] = workflow
        findings = get("/findings")["items"]
        assert len(findings) == 4
        bytask = {f["task_id"]: f for f in findings}
        result["execution_order"] = [
            {
                "stage": s["task_type"],
                "task_id": s["task_id"],
                "finding_id": s["finding_id"],
                "status": bytask[s["task_id"]]["status"],
                "created_at": bytask[s["task_id"]]["created_at"],
                "duration_seconds": bytask[s["task_id"]]["finding_metadata"][
                    "execution"
                ]["duration_seconds"],
                "worker": bytask[s["task_id"]]["submitted_by"],
            }
            for s in workflow["stages"]
        ]
        assert [r["worker"] for r in result["execution_order"]] == subjects
        assert [r["created_at"] for r in result["execution_order"]] == sorted(
            r["created_at"] for r in result["execution_order"]
        )
        final = bytask[workflow["stages"][-1]["task_id"]]
        decisions = get("/policies/findings/" + final["finding_id"] + "/decisions")[
            "items"
        ]
        assert decisions and all(d["result"]["decision"] == "DENY" for d in decisions)
        result["decisions"] = [
            {"decision_id": d["decision_id"], "result": d["result"]["decision"]}
            for d in decisions
        ]
        if args.demo_model_root or args.sandbox_execution:
            from fyp_checks import check_demo

            shadow_token = None
            if args.demo_model_root:
                shadow_token = create_access_token(
                    "acceptance-shadow", "AGENT", {"user_id": service_ids["acceptance-shadow"]}
                )
            result["demo"] = check_demo(
                args, out, base, url, client, run, launch, stop,
                shadow_token,
                create_access_token("acceptance-reviewer", "ADMIN", {"user_id": reviewer_id}),
                final["finding_id"],
            )
        result["audit_count"] = get("/audit")["total"]
        result["workflow_audit"] = get("/audit?resource_id=" + workflow["workflow_id"])[
            "items"
        ]
        count = get("/agent-tasks")["total"]
        stop(api)
        api = launch("api-final-restart", api_command, api_env)
        ready()
        time.sleep(0.6)
        assert (
            get("/findings")["total"] == 4
            and get("/agent-tasks")["total"] == count == 4
        )
        if args.sandbox_execution:
            execution_id = result["demo"]["sandbox"]["execution_id"]
            assert get(f"/sandbox/executions/{execution_id}")["status"] == "SUCCEEDED"
        if args.production:
            unknown = create_access_token(
                "unknown", "AGENT", {"user_id": str(uuid.uuid4())}
            )
            assert (
                client.get(
                    "/api/v1/auth/me", headers={"Authorization": "Bearer " + unknown}
                ).status_code
                == 401
            )
            oversized = client.post("/api/v1/auth/login", content=b"x" * 2097153)
            assert oversized.status_code == 413
            revoked = create_access_token(
                subjects[0], "AGENT", {"user_id": service_ids[subjects[0]]}
            )
            with psycopg2.connect(
                host="127.0.0.1", port=port, user=args.postgres_user, dbname=database
            ) as conn:
                with conn.cursor() as c:
                    c.execute(
                        "UPDATE users SET is_active=false, auth_version=auth_version+1 WHERE id=%s",
                        (service_ids[subjects[0]],),
                    )
            assert (
                client.get(
                    "/api/v1/auth/me", headers={"Authorization": "Bearer " + revoked}
                ).status_code
                == 401
            )
            # A real short expiry (no mocked clock) and replacement credential.
            from jose import jwt

            fresh = create_access_token(
                "acceptance-admin", "ADMIN", {"user_id": adminid}
            )
            claims = jwt.get_unverified_claims(fresh)
            claims["exp"] = int(time.time()) + 2
            short = jwt.encode(claims, base["JWT_SECRET_KEY"], algorithm="HS256")
            assert (
                client.get(
                    "/api/v1/auth/me", headers={"Authorization": "Bearer " + short}
                ).status_code
                == 200
            )
            time.sleep(3)
            assert (
                client.get(
                    "/api/v1/auth/me", headers={"Authorization": "Bearer " + short}
                ).status_code
                == 401
            )
            assert (
                client.get(
                    "/api/v1/auth/me", headers={"Authorization": "Bearer " + fresh}
                ).status_code
                == 200
            )
            result["production_security"] = dict(
                unauthorized_rejected=True,
                revoked_service_rejected=True,
                oversized_rejected=True,
                actual_expiry_rejected=True,
                replacement_token_accepted=True,
            )
            with psycopg2.connect(
                host="127.0.0.1", port=port, user=args.postgres_user, dbname=database
            ) as conn:
                with conn.cursor() as c:
                    c.execute("UPDATE alembic_version SET version_num='0011'")
            time.sleep(2.2)
            assert client.get("/ready").status_code == 503
            with psycopg2.connect(
                host="127.0.0.1", port=port, user=args.postgres_user, dbname=database
            ) as conn:
                with conn.cursor() as c:
                    c.execute("UPDATE alembic_version SET version_num='0012'")
            time.sleep(2.2)
            assert client.get("/ready").status_code == 200
            result["production_security"]["incorrect_migration_not_ready"] = True
            # Revoke this disposable login's connection privilege and terminate its sessions.
            with psycopg2.connect(
                host="127.0.0.1", port=port, user=args.postgres_user, dbname=database
            ) as conn:
                with conn.cursor() as c:
                    c.execute(
                        sql.SQL("ALTER ROLE {} NOLOGIN").format(sql.Identifier(role))
                    )
                    c.execute(
                        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename=%s",
                        (role,),
                    )
            time.sleep(2.2)
            assert client.get("/ready").status_code == 503
            assert client.get("/live").status_code == 200
            result["production_security"]["dependency_failure_not_ready"] = True
        result.update(
            passed=True,
            separate_worker_processes=4,
            restricted_runtime_role=role,
            manual_specialist_task_calls=0,
            llm="disabled",
            security_execution="SANDBOX_REDACTED_REPORT" if args.sandbox_execution else "DISABLED",
            final_restart_preserves_history=True,
        )
    finally:
        for process in reversed(processes):
            stop(process)
        if client:
            client.close()
        for log in logs:
            log.close()
        with pg.cursor() as c:
            if created_db:
                c.execute(
                    sql.SQL("DROP DATABASE {} WITH (FORCE)").format(
                        sql.Identifier(database)
                    )
                )
            if created_role:
                c.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(role)))
        pg.close()
        result["owned_database_and_processes_removed"] = True
        (out / "results.json").write_text(json.dumps(result, indent=2))
    print(
        json.dumps(
            {
                k: result[k]
                for k in (
                    "passed",
                    "elapsed_seconds",
                    "manual_specialist_task_calls",
                    "final_restart_preserves_history",
                )
            }
        )
    )


if __name__ == "__main__":
    main()
