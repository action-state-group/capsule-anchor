"""The served API version is the version pyproject.toml declares."""
import tomllib
from importlib.metadata import version
from pathlib import Path

from fastapi.testclient import TestClient

from capsule_anchor.app import create_app

_PYPROJECT = Path(__file__).resolve().parents[2] / "pyproject.toml"


def test_openapi_version_is_the_pyproject_version():
    declared = tomllib.loads(_PYPROJECT.read_text())["project"]["version"]
    # A stale install (pyproject bumped, package not reinstalled) fails here, not in production.
    assert version("capsule-anchor") == declared
    served = TestClient(create_app()).get("/openapi.json").json()["info"]["version"]
    assert served == declared
