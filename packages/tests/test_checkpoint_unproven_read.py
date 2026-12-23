"""A checkpoint without a consistency proof never becomes a log's state.

A log at sizes 4, 7 and 10, then one more checkpoint signed by the same key."""

import os

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from capsule_anchor.anchoring.checkpoint_cose import issuer_of
from capsule_anchor.anchoring.router import get_service
from capsule_anchor.anchoring.service import LOG_KEY_SEP
from capsule_anchor.anchoring.store import InMemoryLogStore, PostgresLogStore, SqliteLogStore
from capsule_anchor.app import create_app
from tests.pg_isolation import TEST_DATABASE_URL
from tests.signed_read import signed_read_headers
from tests.test_checkpoint_continuity import _Log, _post_checkpoint, _proof_claim

LID = "log-X"

#: With a test database set, the store tests run against it too.
BACKENDS = ["memory", "sqlite", *(["postgres"] if TEST_DATABASE_URL else [])]


def _store(tmp_path, backend):
    if backend == "postgres":
        return PostgresLogStore(os.environ["CAPSULE_ANCHOR_DATABASE_URL"])  # this test's own schema
    return InMemoryLogStore() if backend == "memory" else SqliteLogStore(str(tmp_path / "a.db"))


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


def test_a_log_with_no_proven_checkpoint_has_no_state(monkeypatch, private_key):
    """A tip with no read record (the older register route leaves one), then a
    checkpoint without a proof: there is nothing proven to answer with."""
    client = _client(monkeypatch, "warn")
    get_service()._store.put_checkpoint_witness(  # noqa: SLF001
        LID,
        mmr_size=4,
        mmr_root=_grown(_Log, 4).root_at(4).hex(),
        key_id=private_key.public_key().public_bytes_raw().hex(),
        timestamp="2026-09-06T00:04:00Z",
    )
    assert _post_checkpoint(client, _restarted(private_key, _Other, 7))[0] == 200
    read = _read(client, private_key)
    assert "mmr_size" not in read
    assert [u["mmr_size"] for u in read["unproven"]] == [7]


def test_a_read_that_overlaps_a_replacement_lists_the_replaced_one(monkeypatch, private_key):
    client, log = _client(monkeypatch, "warn"), _Log(LID)
    _witness(client, private_key, log, (4, 7, 10))
    assert _post_checkpoint(client, _restarted(private_key, _Other, 11))[0] == 200
    while log._store.size() < 11:
        log.grow_leaves(1)
    store = get_service()._store  # noqa: SLF001
    last = store.get_last_checkpoint_record

    def proven_arrives_first(*args):
        # Another instance's registration, between this read's queries.
        held = store.get_unproven_checkpoint_records(LID)[0]
        store.put_checkpoint_record(
            LID, 11, {**held, "root": log.root_at(11).hex(), "continuity_grade": "continuity-witnessed"}
        )
        return last(*args)

    monkeypatch.setattr(store, "get_last_checkpoint_record", proven_arrives_first)
    read = _read(client, private_key)
    assert (read["mmr_size"], [u["mmr_size"] for u in read["unproven"]]) == (11, [11])


@pytest.mark.parametrize("grade", ["observed-only", "countersigned-observed"])
@pytest.mark.parametrize("backend", BACKENDS)
def test_a_foreign_record_reads_under_either_grade_name(tmp_path, grade, backend):
    store = _store(tmp_path, backend)
    record = dict(
        root="0" * 64, prev_size=0, prev_root="", key_id="k", timestamp="t", grade=grade, entry_hash="e",
        entry_hash_scheme="s", leaf_index=0, tree_size=1, receipt=b"r", continuity_grade="registered",
    )
    store.put_checkpoint_record("foreign", 7, record)
    assert store.get_last_checkpoint_record("foreign", True)["mmr_size"] == 7
    assert store.get_unproven_checkpoint_records("foreign", True) == []


@pytest.mark.parametrize("backend", BACKENDS)
def test_a_graded_record_is_native_when_its_statement_is_held_or_it_is_enrolled_as_cose(tmp_path, backend):
    store = _store(tmp_path, backend)
    record = dict(
        root="0" * 64, prev_size=0, prev_root="", key_id="k", timestamp="t", grade="mmr-verified",
        entry_hash="e", entry_hash_scheme="s", leaf_index=0, tree_size=1, receipt=b"r",
        continuity_grade="registered",
    )
    store.put_checkpoint_record("log", 7, record)
    assert store.get_last_checkpoint_record("log")["mmr_size"] == 7  # the JSON form, enrolled or no longer
    assert store.get_last_checkpoint_record("log", True) is None  # enrolled as COSE
    store.put_checkpoint_registration("c", b"r", 0, 1, "id", "log", "sig", "e", "registered")
    assert store.get_last_checkpoint_record("log") is None
    assert [r["mmr_size"] for r in store.get_unproven_checkpoint_records("log")] == [7]


@pytest.mark.parametrize(
    "log_id,issuer",
    [
        ("https://p.example", "https://p.example"),
        ("https://p.example/logs/1", "https://p.example"),
        (f"https://p.example{LOG_KEY_SEP}my-log", "https://p.example"),
    ],
)
def test_the_issuer_of_a_log_key(log_id, issuer):
    assert issuer_of(log_id) == issuer


@pytest.mark.parametrize("backend", BACKENDS)
def test_a_proven_checkpoint_replaces_a_record_unproven_by_enrollment(tmp_path, backend):
    store = _store(tmp_path, backend)
    record = dict(
        root="0" * 64, prev_size=0, prev_root="", key_id="k", timestamp="t", grade="mmr-verified",
        entry_hash="e", entry_hash_scheme="s", leaf_index=0, tree_size=1, receipt=b"r",
        continuity_grade="registered",
    )
    store.put_checkpoint_record("log", 7, record)
    proven = {**record, "root": "1" * 64, "entry_hash": "f", "continuity_grade": "continuity-witnessed"}
    assert store.put_checkpoint_record("log", 7, proven)
    assert store.get_last_checkpoint_record("log", True)["root"] == "1" * 64


@pytest.mark.parametrize("backend", BACKENDS)
def test_a_record_without_a_proof_takes_no_position(tmp_path, backend):
    store = _store(tmp_path, backend)
    record = dict(
        root="0" * 64, prev_size=0, prev_root="", key_id="k", timestamp="t", grade="mmr-verified",
        entry_hash="e", entry_hash_scheme="s", leaf_index=0, tree_size=1, receipt=b"r",
        continuity_grade="registered",
    )
    store.put_checkpoint_record("log", 7, record)
    foreign = {**record, "root": "1" * 64, "entry_hash": "f", "grade": "observed-only"}
    assert store.put_checkpoint_record("log", 7, foreign)
    assert store.get_last_checkpoint_record("log")["root"] == "0" * 64
