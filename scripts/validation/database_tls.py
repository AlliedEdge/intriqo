#!/usr/bin/env python3
"""Exercise actual asyncpg TLS verification using an owned disposable PostgreSQL cluster."""

import argparse
import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument(
        "--postgres-bin", type=Path, default=Path("/usr/lib/postgresql/18/bin")
    )
    args = parser.parse_args()
    out = args.output_dir.resolve()
    out.mkdir(parents=True, exist_ok=False)
    pg = out / "pg"
    env = {
        **os.environ,
        "APP_ENV": "test",
        "DATABASE_TRANSPORT": "verify-full",
        "DATABASE_CA_FILE": str(out / "server.crt"),
    }
    os.environ.update(env)
    sys.path.insert(0, str(ROOT / "control-plane/src"))
    from intriqo.config import get_settings
    from intriqo.db.session import _build_engine
    from sqlalchemy import text

    def run(command):
        with (out / "commands.log").open("a") as log:
            subprocess.run(
                list(map(str, command)), stdout=log, stderr=log, check=True, timeout=30
            )

    for name, san in (("server", "IP:127.0.0.1"), ("other", "DNS:other.invalid")):
        run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=test-only",
                "-addext",
                "subjectAltName=" + san,
                "-keyout",
                out / (name + ".key"),
                "-out",
                out / (name + ".crt"),
            ]
        )
        (out / (name + ".key")).chmod(0o600)
    run(
        [
            args.postgres_bin / "initdb",
            "-D",
            pg,
            "-U",
            "tls_test",
            "--encoding=UTF8",
            "--no-locale",
            "--auth=trust",
        ]
    )
    with (pg / "postgresql.conf").open("a") as config:
        config.write(
            f"\nssl=on\nssl_cert_file='{out / 'server.crt'}'\nssl_key_file='{out / 'server.key'}'\n"
        )
    started = False
    result = {}

    async def verify():
        async def connect(host):
            engine = _build_engine(
                f"postgresql+asyncpg://tls_test@{host}:{args.port}/postgres"
            )
            try:
                async with engine.connect() as conn:
                    return await conn.scalar(
                        text("SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()")
                    )
            finally:
                await engine.dispose()

        assert await connect("127.0.0.1") is True
        result["verified_connection_encrypted"] = True
        try:
            await connect("localhost")
        except Exception:
            result["hostname_mismatch_rejected"] = True
        else:
            raise AssertionError("Hostname verification missing")
        get_settings().database_ca_file = str(out / "other.crt")
        try:
            await connect("127.0.0.1")
        except Exception:
            result["untrusted_certificate_rejected"] = True
        else:
            raise AssertionError("Certificate verification missing")

    try:
        run(
            [
                args.postgres_bin / "pg_ctl",
                "-D",
                pg,
                "-l",
                out / "postgres.log",
                "-o",
                f"-p {args.port} -h 127.0.0.1 -k {out}",
                "start",
            ]
        )
        started = True
        asyncio.run(verify())
    finally:
        if started:
            run([args.postgres_bin / "pg_ctl", "-D", pg, "stop", "-m", "fast"])
        for path in out.glob("*.key"):
            path.unlink()
    result["passed"] = True
    (out / "results.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
