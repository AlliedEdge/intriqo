"""The host launcher must not give reasoning workers Control Plane secrets."""
import importlib.util
from pathlib import Path


def test_worker_environment_is_an_allowlist():
    root = Path(__file__).resolve().parents[2]
    spec = importlib.util.spec_from_file_location("agent_environment", root / "scripts/run-agent.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    source = {"JWT_SECRET_KEY": "test-signing-key", "DATABASE_URL": "test-database",
              "RESEND_API_KEY": "test-mail", "INTRIQO_CONTROL_PLANE_TOKEN": "test-ingester",
              "INTRIQO_AGENT_TOKEN": "test-worker", "INTRIQO_CONTROL_PLANE_URL": "http://127.0.0.1:8000",
              "PATH": "/usr/bin", "PYTHONPATH": "/untrusted", "UNEXPECTED_SECRET": "test-secret"}
    result = module.worker_environment(source)
    assert result["INTRIQO_AGENT_TOKEN"] == "test-worker"
    assert result["INTRIQO_CONTROL_PLANE_URL"] == "http://127.0.0.1:8000"
    assert result["PYTHONPATH"] == str(root / "agents/src")
    assert not {"JWT_SECRET_KEY", "DATABASE_URL", "RESEND_API_KEY", "INTRIQO_CONTROL_PLANE_TOKEN", "UNEXPECTED_SECRET"} & result.keys()
    assert source["JWT_SECRET_KEY"] == "test-signing-key"
    assert '"$INTRIQO_ROOT_DIR/scripts/run-agent.py"' in (root / "scripts/start-intriqo.sh").read_text()
