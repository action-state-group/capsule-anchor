"""A checkpoint without a consistency proof never becomes a log's state.

A log at sizes 4, 7 and 10, then one more checkpoint signed by the same key."""

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from capsule_anchor.app import create_app
from tests.signed_read import signed_read_headers
from tests.test_checkpoint_continuity import _Log, _post_checkpoint, _proof_claim

LID = "log-X"


@pytest.fixture
def private_key():
    return Ed25519PrivateKey.generate()


class _Other(_Log):
    """The same log id and key, a different history."""

    def grow_leaves(self, n):
        real, self.log_id = self.log_id, self.log_id + "-other"
        try:
            return super().grow_leaves(n)
        finally:
            self.log_id = real


def _grown(cls, size):
    log = cls(LID)
    while log._store.size() < size:
        log.grow_leaves(1)
    assert log._store.size() == size
    return log


def _client(monkeypatch, policy):
    if policy is None:
        monkeypatch.delenv("CAPSULE_ANCHOR_REQUIRE_CONSISTENCY_PROOF", raising=False)
    else:
        monkeypatch.setenv("CAPSULE_ANCHOR_REQUIRE_CONSISTENCY_PROOF", policy)
    return TestClient(create_app())


def _witness(client, key, log, sizes, prev=0):
    for size in sizes:
        while log._store.size() < size:
            log.grow_leaves(1)
        proof = _proof_claim(log.proof(prev, size)) if prev else None
        cose = log.checkpoint_cose(
            key, size=size, prev_size=prev, issued_at=f"2026-09-06T00:{size:02d}:00Z", consistency_proof=proof
        )
        status, body = _post_checkpoint(client, cose)
        assert status == 200, body
        prev = size


def _restarted(key, cls, size):
    return _grown(cls, size).checkpoint_cose(key, size=size, prev_size=0, issued_at="2026-09-07T00:00:00Z")


def _read(client, key):
    response = client.get(f"/checkpoints/{LID}", headers=signed_read_headers(key, LID))
    assert response.status_code == 200, response.text
    return response.json()


HISTORIES = [(_Log, 1), *[(_Other, size) for size in (1, 4, 7, 8, 10, 11, 15)]]


@pytest.mark.parametrize("history,size", HISTORIES)
def test_the_default_refuses_a_checkpoint_without_a_proof(monkeypatch, private_key, history, size):
    client, log = _client(monkeypatch, None), _Log(LID)
    _witness(client, private_key, log, (4, 7, 10))
    status, body = _post_checkpoint(client, _restarted(private_key, history, size))
    assert status == 409
    assert body["detail"]["code"] == "consistency_proof_required"
    read = _read(client, private_key)
    assert (read["mmr_size"], read["unproven"]) == (10, [])


@pytest.mark.parametrize("policy", ["warn", "off"])
@pytest.mark.parametrize("history,size", HISTORIES)
def test_the_read_never_moves_without_a_proof(monkeypatch, private_key, policy, history, size):
    client, log = _client(monkeypatch, policy), _Log(LID)
    _witness(client, private_key, log, (4, 7, 10))
    before = _read(client, private_key)
    status, body = _post_checkpoint(client, _restarted(private_key, history, size))
    assert (status, body["continuity_grade"]) == (200, "registered")
    read = _read(client, private_key)
    assert (read["mmr_size"], read["root"]) == (before["mmr_size"], before["root"])
    # A size already held keeps its proven record; a second root there is an equivocation.
    if size in (4, 7, 10):
        assert read["unproven"] == []
        assert [e["mmr_size"] for e in read["equivocations"]] == ([size] if history is _Other else [])
    else:
        assert [u["mmr_size"] for u in read["unproven"]] == [size]


def test_a_proven_checkpoint_takes_the_position_an_unproven_one_holds(monkeypatch, private_key):
    client, log = _client(monkeypatch, "warn"), _Log(LID)
    _witness(client, private_key, log, (4, 7, 10))
    assert _post_checkpoint(client, _restarted(private_key, _Other, 11))[0] == 200
    _witness(client, private_key, log, (11,), prev=10)
    read = _read(client, private_key)
    assert (read["mmr_size"], read["continuity_grade"]) == (11, "continuity-witnessed")
    assert read["root"] == log.root_at(11).hex()
    assert read["unproven"] == []
    assert [e["mmr_size"] for e in read["equivocations"]] == [11]
