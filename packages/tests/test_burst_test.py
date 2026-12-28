"""``deploy/burst_test.py``: what it submits is accepted, and a public host needs the flag."""
from __future__ import annotations

import asyncio
import importlib.util
from pathlib import Path

import httpx
import pytest
from capsule_anchor.app import create_app

_SPEC = importlib.util.spec_from_file_location(
    "burst_test", Path(__file__).resolve().parents[2] / "deploy" / "burst_test.py"
)
burst_test = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(burst_test)


def test_every_submission_is_accepted_by_a_witness():
    args = burst_test.parse(["--host", "http://127.0.0.1:9", "--other-logs", "2", "--rate", "50", "--duration", "0.3"])
    results = asyncio.run(burst_test.run(args, httpx.ASGITransport(app=create_app())))
    for label in ("measured log", "other log 0", "other log 1"):
        codes = [code for code, _ in results[label]]
        assert len(codes) > 2 and set(codes) == {200}, (label, codes)
    assert {code for code, _ in results["read /health"]} == {200}


@pytest.mark.parametrize("host", ["http://localhost:8000", "http://127.0.0.1", "http://10.0.0.5", "http://[::1]:8000"])
def test_a_local_host_needs_no_flag(host):
    assert burst_test.parse(["--host", host]).host == host


@pytest.mark.parametrize(
    "host", ["https://witness.agentactioncapsule.org", "http://8.8.8.8", "http://localhost.example.org", "http://2130706433"]
)
def test_a_public_host_is_refused_without_the_flag(host):
    with pytest.raises(SystemExit):
        burst_test.parse(["--host", host])
    assert burst_test.parse(["--host", host, "--allow-public-host"]).host == host


@pytest.mark.parametrize("extra", [["--rate", "0"], ["--duration", "-1"], ["--other-logs", "-1"]])
def test_nonsense_numbers_are_refused(extra):
    with pytest.raises(SystemExit):
        burst_test.parse(["--host", "http://127.0.0.1", *extra])


def test_a_host_without_a_scheme_is_refused():
    with pytest.raises(SystemExit):
        burst_test.parse(["--host", "127.0.0.1:8000", "--allow-public-host"])
