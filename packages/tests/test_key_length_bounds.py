# SPDX-License-Identifier: Apache-2.0
"""capsule-anchor#176, #179: over-long log keys and statement subjects.

Both are database index keys. Unbounded, Postgres refused the insert and the
client was told 429 "the log is busy"; they are refused with a 400 that names
the bound. Random text, so Postgres cannot compress an accepted key to fit.
"""

from __future__ import annotations

import base64
import json
import secrets

import pytest
from capsule_anchor.anchoring import router, service
from capsule_anchor.app import create_app
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from .pg_isolation import TEST_DATABASE_URL
from .test_checkpoint_continuity import _post_checkpoint
from .test_checkpoint_draft04_wire import _first, _stmt
from .test_checkpoint_json import _allowlist
from .test_checkpoint_json import _checkpoint as _json_checkpoint
from .test_checkpoint_witness import _build_statement, _checkpoint
from .test_checkpoints_and_register_witness_host import key  # noqa: F401 -- fixture

_BOUND = 1024


@pytest.fixture()
def client(monkeypatch) -> TestClient:
    monkeypatch.setattr(router, "_POST_LIMITER", router._SlidingWindowLimiter(max_calls=1000, window_s=60.0))
    return TestClient(create_app())


def _text(n: int) -> str:
    return secrets.token_urlsafe(n)[:n]


def _register(client, statement: bytes) -> tuple[int, dict]:
    resp = client.post(
        "/transparency/register-statement",
        json={"signed_statement_b64": base64.b64encode(statement).decode("ascii")},
    )
    return resp.status_code, resp.json()


def _tree_size(client) -> int:
    return client.get("/anchor/sth").json()["tree_size"]


# Each form a COSE checkpoint names its log by, as (iss, sub) whose log_id is
# ``n`` bytes long.
_FORMS = {
    "iss": lambda n: (iss := _text(n), iss),
    "iss#size": lambda n: (iss := _text(n), f"{iss}#4"),
    "logs": lambda n: (iss := _text(n - 7), f"{iss}/logs/1"),
    "logs-digits": lambda n: ("a", "a/logs/" + "".join(secrets.choice("0123456789") for _ in range(n - 7))),
    "constant-sub": lambda n: (_text(n - 5), "log7"),
    "multibyte": lambda n: (iss := "é" * (n // 2) + "a" * (n % 2), iss),
}


@pytest.mark.parametrize("form", _FORMS)
def test_a_checkpoint_log_id_is_bounded_in_every_form(client, key, form):  # noqa: F811
    iss, sub = _FORMS[form](_BOUND)
    status, body = _post_checkpoint(client, _stmt(key, _first(4), iss=iss, sub=sub))
    assert status == 200, body
    for n in (_BOUND + 1, 8000):
        iss, sub = _FORMS[form](n)
        before = _tree_size(client)
        status, body = _post_checkpoint(client, _stmt(key, _first(4), iss=iss, sub=sub))
        assert status == 400 and str(_BOUND) in body["detail"], body
        assert _tree_size(client) == before


def test_an_mmr_checkpoint_log_id_is_bounded(client, key):  # noqa: F811
    def statement(log_id):
        return _build_statement(_checkpoint(log_id, mmr_size=10, prev_size=0), key)

    status, body = _register(client, statement(_text(_BOUND)))
    assert status == 200, body
    for log_id in (_text(_BOUND + 1), _text(8000), "é" * 512 + "a"):
        before = _tree_size(client)
        status, body = _register(client, statement(log_id))
        assert status == 400 and str(_BOUND) in body["detail"], body
        assert _tree_size(client) == before


@pytest.mark.parametrize("field", ["log_id", "key_id", "timestamp"])
def test_an_mmr_checkpoint_with_a_lone_surrogate_is_refused(client, key, field):  # noqa: F811
    payload = _checkpoint("log-s", mmr_size=10, prev_size=0)
    payload[field] = "\ud800"
    status, body = _register(client, _build_statement(payload, key))
    assert status == 400 and field in body["detail"], body


def test_a_statement_sub_is_bounded(client, key):  # noqa: F811
    def statement(sub):
        return _stmt(key, {"n": 1}, iss="a", sub=sub)

    status, body = _register(client, statement(_text(_BOUND)))
    assert status == 200, body
    for sub in (_text(_BOUND + 1), _text(8000), "é" * 512 + "a"):
        before = _tree_size(client)
        status, body = _register(client, statement(sub))
        assert status == 400 and str(_BOUND) in body["detail"], body
        assert _tree_size(client) == before
        assert client.get("/transparency/statements", params={"subject": sub}).json()["entries"] == []


@pytest.mark.parametrize("what", ["sub", "log_id"])
def test_a_statement_accepted_before_the_bound_still_gets_its_receipt(client, key, monkeypatch, what):  # noqa: F811
    long = _text(_BOUND + 100)
    if what == "sub":
        statement = _stmt(key, {"n": 1}, iss="a", sub=long)
        bound = "MAX_STATEMENT_SUB_BYTES"
    else:
        statement = _build_statement(_checkpoint(long, mmr_size=10, prev_size=0), key)
        bound = "MAX_LOG_KEY_BYTES"
    with monkeypatch.context() as earlier:
        earlier.setattr(service, bound, 2000)
        status, first = _register(client, statement)
    assert status == 200, first
    status, again = _register(client, statement)
    assert status == 200, again
    assert again["receipt_b64"] == first["receipt_b64"]


def test_the_registration_policy_lists_the_bounds(client):
    assert client.get("/transparency/registration-policy").json()["acceptance_limits"] == {
        "statement_cwt_sub_max_utf8_bytes": 1024,
        "checkpoint_log_id_max_utf8_bytes": 1024,
        "checkpoint_constant_sub_max_utf8_bytes": 256,
        "checkpoint_constant_sub": "a sub other than iss, iss#<log_size> and iss/logs/<N>",
    }

# capsule-anchor#180: Postgres text holds no NUL, so one in an identifier is
# refused with a 400 that says so. Each COSE form keeps its own (iss, sub) shape.
_NUL_FORMS = {
    "iss": lambda: ("a\x00b", "a\x00b"),
    "iss#size": lambda: ("a\x00b", "a\x00b#4"),
    "logs": lambda: ("a\x00b", "a\x00b/logs/1"),
    "constant-sub-in-iss": lambda: ("a\x00b", "log7"),
    "constant-sub-in-sub": lambda: ("a", "log\x007"),
}


def _grown_log(client, key) -> int:  # noqa: F811
    status, body = _register(client, _stmt(key, {"n": 0}, iss="a", sub="first"))
    assert status == 200, body
    return _tree_size(client)


@pytest.mark.parametrize("form", _NUL_FORMS)
def test_a_checkpoint_with_a_nul_is_refused_in_every_form(client, key, form):  # noqa: F811
    iss, sub = _NUL_FORMS[form]()
    before = _grown_log(client, key)
    status, body = _post_checkpoint(client, _stmt(key, _first(4), iss=iss, sub=sub))
    assert status == 400 and "NUL" in body["detail"], body
    assert _tree_size(client) == before


def test_a_checkpoint_without_a_sub_is_still_refused(client, key):  # noqa: F811
    status, body = _post_checkpoint(client, _stmt(key, _first(4), iss="a", sub=None))
    assert status == 400 and "subject" in body["detail"], body


@pytest.mark.parametrize("what", ["sub", "log_id"])
def test_a_statement_with_a_nul_is_refused(client, key, what):  # noqa: F811
    if what == "sub":
        statement = _stmt(key, {"n": 1}, iss="a", sub="a\x00b")
    else:
        statement = _build_statement(_checkpoint("a\x00b", mmr_size=10, prev_size=0), key)
    before = _grown_log(client, key)
    status, body = _register(client, statement)
    assert status == 400 and "NUL" in body["detail"], body
    assert what in body["detail"], body
    assert _tree_size(client) == before


@pytest.mark.skipif(TEST_DATABASE_URL is not None, reason="Postgres never held a NUL")
@pytest.mark.parametrize("what", ["sub", "log_id", "key_id", "timestamp"])
def test_a_statement_accepted_with_a_nul_still_gets_its_receipt(client, key, monkeypatch, what):  # noqa: F811
    if what == "sub":
        statement = _stmt(key, {"n": 1}, iss="a", sub="a\x00b")
    else:
        payload = _checkpoint("log-n", mmr_size=10, prev_size=0)
        payload[what] = "a\x00b"
        statement = _build_statement(payload, key)
    with monkeypatch.context() as earlier:
        earlier.setattr(service, "_has_nul", lambda value: False)
        status, first = _register(client, statement)
    assert status == 200, first
    before = _tree_size(client)
    status, again = _register(client, statement)
    assert status == 200, again
    assert again["receipt_b64"] == first["receipt_b64"]
    assert _tree_size(client) == before


def test_a_digest_that_reads_as_a_statement_with_a_nul_sub_is_refused(client):
    # COSE_Sign1 in exactly 32 bytes: {15: {2: "\x00"}} protected, empty payload.
    digest = bytes.fromhex("d28446a10fa1026100a04054" + "00" * 20)
    resp = client.post("/register", json={"capsule_id": digest.hex()})
    assert resp.status_code == 400 and "NUL" in resp.json()["detail"], resp.text


# capsule-anchor#183: every other input that reaches Postgres text.


def _assert_nul_refused(status: int, body: dict, field: str) -> None:
    assert status == 400, body
    assert field in body["detail"] and "U+0000 (NUL)" in body["detail"], body


@pytest.mark.parametrize("field", ["key_id", "timestamp"])
def test_an_mmr_checkpoint_with_a_nul_is_refused(client, key, field):  # noqa: F811
    payload = _checkpoint("log-n", mmr_size=10, prev_size=0)
    payload[field] = "a\x00b"
    before = _grown_log(client, key)
    _assert_nul_refused(*_register(client, _build_statement(payload, key)), field)
    assert _tree_size(client) == before


def test_a_cose_checkpoint_with_a_nul_issued_at_is_refused(client, key):  # noqa: F811
    before = _grown_log(client, key)
    claims = {**_first(4), "issued_at": "a\x00b"}
    status, body = _post_checkpoint(client, _stmt(key, claims, iss="a", sub="a"))
    _assert_nul_refused(status, body, "issued_at")
    assert _tree_size(client) == before


def test_a_statements_query_with_a_nul_subject_is_refused(client):
    resp = client.get("/transparency/statements", params={"subject": "a\x00b"})
    _assert_nul_refused(resp.status_code, resp.json(), "subject")


@pytest.mark.parametrize(
    "url, field",
    [("/checkpoints/a%00b", "log_id"), ("/checkpoints/a%00b?sub=s", "log_id"), ("/checkpoints/a?sub=a%00b", "sub")],
)
def test_a_checkpoint_read_with_a_nul_is_refused(client, url, field):
    resp = client.get(url)
    _assert_nul_refused(resp.status_code, resp.json(), field)
    assert resp.headers["Cache-Control"] == "no-store"


@pytest.mark.parametrize("field", ["log_id", "key_id", "timestamp"])
def test_a_json_checkpoint_with_a_nul_is_refused(client, key, monkeypatch, field):  # noqa: F811
    signer = Ed25519PrivateKey.generate()
    log_id = "a\x00b" if field == "log_id" else "log-j"
    allowlist = _allowlist(log_id=log_id, pubkey_hex=signer.public_key().public_bytes_raw().hex())
    monkeypatch.setattr(router, "_SUBMITTERS", allowlist)
    overrides = {} if field == "log_id" else {field: "a\x00b"}
    cp = _json_checkpoint(signer, log_id=log_id, mmr_size=4, **overrides)
    before = _grown_log(client, key)
    resp = client.post("/checkpoints", json=cp, headers={"Content-Type": "application/cll-checkpoint+json"})
    _assert_nul_refused(resp.status_code, resp.json(), field)
    assert _tree_size(client) == before


@pytest.mark.parametrize("field", ["log_id", "key_id", "timestamp"])
def test_a_json_checkpoint_with_a_lone_surrogate_is_refused(client, key, monkeypatch, field):  # noqa: F811
    signer = Ed25519PrivateKey.generate()
    log_id = "a\ud800" if field == "log_id" else "log-j"
    allowlist = _allowlist(log_id=log_id, pubkey_hex=signer.public_key().public_bytes_raw().hex())
    monkeypatch.setattr(router, "_SUBMITTERS", allowlist)
    overrides = {} if field == "log_id" else {field: "a\ud800"}
    cp = _json_checkpoint(signer, log_id=log_id, mmr_size=4, **overrides)
    before = _grown_log(client, key)
    resp = client.post(
        "/checkpoints",
        content=json.dumps(cp).encode(),  # ASCII: the surrogate travels as an escape
        headers={"Content-Type": "application/cll-checkpoint+json"},
    )
    assert resp.status_code == 400, resp.text
    assert resp.json()["detail"] == f"{field} must be valid Unicode text"
    assert _tree_size(client) == before
