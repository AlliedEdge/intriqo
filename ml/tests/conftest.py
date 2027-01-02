"""Separate research fixtures from tests that run on a clean checkout."""

import os
from pathlib import Path

import pytest

_ARTIFACTS = Path(__file__).resolve().parents[1] / "artifacts"


def research_root() -> Path:
    return Path(os.environ.get("INTRIQO_RESEARCH_ARTIFACTS", _ARTIFACTS))


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--require-research-inputs",
        action="store_true",
        help="Fail research integration tests if their declared inputs are missing.",
    )


@pytest.fixture(autouse=True)
def require_research_inputs(request: pytest.FixtureRequest) -> None:
    markers = list(request.node.iter_markers("research_inputs"))
    if not markers:
        return

    missing = []
    for group, *names in (inputs for marker in markers for inputs in marker.args):
        if group == "artifacts":
            root = research_root()
        elif group == "phase05b":
            location = os.environ.get("INTRIQO_PHASE05B_ARTIFACTS")
            if not location:
                missing.append("INTRIQO_PHASE05B_ARTIFACTS is unset")
                continue
            root = Path(location)
        else:
            pytest.fail(f"Unknown research input group {group}")

        missing.extend(
            str(root / name) for name in names if not (root / name).is_file()
        )

    if missing:
        reason = "Missing research inputs: " + ", ".join(missing)
        if request.config.getoption("--require-research-inputs"):
            pytest.fail(reason, pytrace=False)
        pytest.skip(reason)
