"""``deploy/burst_test.py``: what it submits is accepted, and a public host needs the flag."""
from __future__ import annotations

import asyncio
import importlib.util
from pathlib import Path

import httpx
import pytest
from capsule_anchor.anchoring.router import get_service
from capsule_anchor.app import create_app

_SPEC = importlib.util.spec_from_file_location(
    "burst_test", Path(__file__).resolve().parents[2] / "deploy" / "burst_test.py"
)
burst_test = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(burst_test)


_LOCAL = ["--host", "http://127.0.0.1:9", "--rate", "1000", "--duration", "60", "--max-per-log", "3"]


def test_every_submission_is_accepted_by_a_witness():
    app = create_app()
    args = burst_test.parse([*_LOCAL, "--other-logs", "2"])
    results, elapsed = asyncio.run(burst_test.run(args, httpx.ASGITransport(app=app)))
    for label in ("measured log", "other log 0", "other log 1"):
        assert [code for code, _ in results[label]] == [200, 200, 200]
    for label in ("read /health", "read /anchor/sth"):
        assert {code for code, _ in results[label]} == {200}
    assert get_service().log_size() == 9
    burst_test.report(results, elapsed)


def test_a_named_log_can_be_run_again():
    app = create_app()
    args = burst_test.parse([*_LOCAL, "--other-logs", "0", "--log-id", "again", "--key-hex", "11" * 32])
    for expected in ([200, 200, 200], [409, 200, 200]):
        results, _ = asyncio.run(burst_test.run(args, httpx.ASGITransport(app=app)))
        assert [code for code, _ in results["measured log"]] == expected
    assert get_service().log_size() == 5


def test_the_client_takes_no_proxy_and_follows_no_redirect(monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.example:3128")
    client = burst_test.client_for()
    assert not client.trust_env and not client.follow_redirects and not client._mounts


@pytest.mark.parametrize("body", [b"<html>conflict</html>", b"[1]", b'{"detail": "no"}'])
def test_an_unexpected_409_is_an_ordinary_refusal(body):
    transport = httpx.MockTransport(lambda request: httpx.Response(409, content=body))
    args = burst_test.parse([*_LOCAL, "--other-logs", "0"])
    results, _ = asyncio.run(burst_test.run(args, transport))
    assert [code for code, _ in results["measured log"]] == [409, 409, 409]


def test_the_run_ends_at_its_duration():
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json={}))
    args = burst_test.parse(["--host", "http://127.0.0.1:9", "--other-logs", "0", "--rate", "0.1", "--duration", "0.2"])
    _, elapsed = asyncio.run(burst_test.run(args, transport))
    assert elapsed < 2


def test_refusals_are_timed_apart(capsys):
    burst_test.report({"measured log": [(200, 1.0)] * 9 + [(429, 0.001)] * 991}, 10.0)
    out = capsys.readouterr().out
    assert "accepted: 9 at p50=1000ms" in out and "refused or failed: 991 at p50=1ms" in out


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


@pytest.mark.parametrize("extra", [["--rate", "0"], ["--rate", "nan"], ["--duration", "-1"], ["--duration", "inf"], ["--other-logs", "-1"],
                                   ["--max-per-log", "0"]])
def test_nonsense_numbers_are_refused(extra):
    with pytest.raises(SystemExit):
        burst_test.parse(["--host", "http://127.0.0.1", *extra])


def test_a_host_without_a_scheme_is_refused():
    with pytest.raises(SystemExit):
        burst_test.parse(["--host", "127.0.0.1:8000", "--allow-public-host"])
