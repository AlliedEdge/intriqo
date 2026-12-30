"""Create the initial native configuration with installer-owned permissions."""

from pathlib import Path
from secrets import token_urlsafe

config = Path("/etc/intriqo-native")
database = {name: token_urlsafe(48) for name in (
    "POSTGRES_PASSWORD", "INTRIQO_DB_OWNER_PASSWORD", "INTRIQO_DB_API_PASSWORD",
)}
app = {
    "APP_ENV": "production",
    "DATABASE_URL": f"postgresql+asyncpg://intriqo_api:{database['INTRIQO_DB_API_PASSWORD']}@localhost/intriqo",
    "DATABASE_SOCKET_DIR": "/run/intriqo-native-db",
    "RUNTIME_DATABASE_USER": "intriqo_api",
    "JWT_SECRET_KEY": token_urlsafe(48),
    "SETUP_TOKEN": token_urlsafe(48),
    "SELF_HOSTED_ORIGIN": "http://127.0.0.1:8080",
    "FRONTEND_BASE_URL": "http://127.0.0.1:8080",
    "INTRIQO_BIND_HOST": "127.0.0.1",
    "INTRIQO_PORT": "8080",
    "CORS_ALLOW_ORIGINS": "[]",
    "EVENT_INGESTION_ACTORS": """'["engine-ingester","ml-ingester"]'""",
    "TRUSTED_EVENT_INGESTION_ACTORS": """'["engine-ingester"]'""",
    "ML_ANOMALY_INGESTION_ACTORS": """'["ml-ingester"]'""",
    "INVESTIGATION_AGENT_ACTORS": """'["investigation-worker"]'""",
    "INTRIQO_UI_DIR": "/usr/lib/intriqo-native/ui",
    "INTRIQO_INSTALL_CREDENTIALS": "/var/lib/intriqo-native/credentials",
    "INTRIQO_INSTALL_GROUP_CREDENTIALS": "true",
    "INTRIQO_SPOOL_STATUS_FILE": "/var/lib/intriqo-native/spool/status.json",
}
worker = {
    "INTRIQO_PORT": "8080",
    "INTRIQO_CONTROL_PLANE_URL": "http://127.0.0.1:8080",
    "INTRIQO_SPOOL_INPUT_FILE": "/var/lib/intriqo-native/capture/events.jsonl",
    "INTRIQO_SPOOL_DB": "/var/lib/intriqo-native/spool/events.sqlite",
    "INTRIQO_SPOOL_STATUS_FILE": "/var/lib/intriqo-native/spool/status.json",
    "INTRIQO_SPOOL_INPUT_ROTATE_BYTES": "16777216",
}

for name, settings in (
    ("database", database), ("app", app), ("worker", worker),
    ("sensor", {"INTRIQO_INTERFACE": "lo", "INTRIQO_CAPTURE_DIR": "/var/lib/intriqo-native/capture",
                "INTRIQO_ENGINE_BINARY": "/usr/lib/intriqo-native/intriqo-engine"}),
):
    with (config / f"{name}.env").open("x") as output:
        output.writelines(f"{key}={value}\n" for key, value in settings.items())
