"""capsule-anchor#197: the witness keeps the ML-DSA public key a checkpoint was verified under and
serves it to Auditors (CLL -05; RFC 9943 Section 5.1.1.2: the key is collateral data, and an ML-DSA
``kid`` is only a thumbprint).

What the key proves is what these tests check from the Auditor's side: it hashes to the ``kid``, and
the checkpoint verifies under it. That the key is the log's producer is the Auditor's own decision.
"""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta

import cbor2
import pytest
from capsule_anchor.anchoring import router
from capsule_anchor.anchoring.checkpoint_cose import parse_and_verify_checkpoint_cose
from capsule_anchor.anchoring.checkpoint_keys import ml_dsa_thumbprint
from capsule_anchor.anchoring.service import AnchorerService
from capsule_anchor.anchoring.store import InMemoryLogStore, SqliteLogStore
from capsule_anchor.app import create_app
from fastapi.testclient import TestClient

from .pg_isolation import TEST_DATABASE_URL
from .signed_read import signed_read_headers
from .test_checkpoint_cnsa import CASES, _key_header as _cnsa_key_header
from .test_checkpoint_mldsa import (  # noqa: F401 - vector and client are fixtures
    _PRIVATE,
    VECTORS,
    _b64url,
    _enroll,
    _key_header,
    _send,
    _signer,
    client,
    vector,
)

_IN_MEMORY_ONLY = pytest.mark.skipif(
    TEST_DATABASE_URL is not None, reason="reaches into the in-memory store's dicts"
)


def _auditor_check(client, kid_hex: str, statement: bytes, alg: int):  # noqa: F811
    """What an Auditor does with a served key: the thumbprint must equal the kid, and the
    checkpoint must verify under that key alone."""
    resp = client.get(f"/checkpoint-keys/{kid_hex}")
    assert resp.status_code == 200, resp.text
    assert resp.headers["content-type"] == "application/cbor"
    cose_key = cbor2.loads(resp.content)
    assert cose_key[1] == 7 and cose_key[3] == alg and cose_key[2] == bytes.fromhex(kid_hex)
    pub = cose_key[-1]
    assert ml_dsa_thumbprint(alg, pub, "sha384" if len(kid_hex) == 96 else "sha256").hex() == kid_hex
    assert parse_and_verify_checkpoint_cose(statement, submitted_key=pub)["key_id"] == kid_hex
    return pub


def test_the_key_a_checkpoint_was_verified_under_is_served(client, vector):  # noqa: F811
    status, body = _send(client, vector)
    assert status == 200, body
    pub = _auditor_check(client, vector["kid_hex"], bytes.fromhex(vector["first_hex"]), vector["alg"])
    assert pub.hex() == vector["public_key_hex"]


def test_a_cnsa_checkpoints_key_is_served_under_its_sha384_kid(monkeypatch, client):  # noqa: F811
    monkeypatch.setenv("CAPSULE_ANCHOR_RECEIPT_MLDSA87_KEY", "07" * 32)
    client = TestClient(create_app())
    case = CASES["cnsa2-ml-dsa-87-cp1"]
    pub = bytes.fromhex(case["key"]["pub"])
    resp = client.post("/checkpoints", content=bytes.fromhex(case["cose_hex"]), headers=_cnsa_key_header(pub))
    assert resp.status_code == 200, resp.text
    kid_hex = ml_dsa_thumbprint(-50, pub, "sha384").hex()
    assert len(kid_hex) == 96 and kid_hex == case["kid"]
    assert _auditor_check(client, kid_hex, bytes.fromhex(case["cose_hex"]), -50) == pub


def test_an_enrolled_logs_pinned_key_is_served(client, vector):  # noqa: F811
    public = bytes.fromhex(vector["public_key_hex"])
    _enroll(log_id=vector["log_id"], pubkey=public, alg={-49: "ML-DSA-65", -50: "ML-DSA-87"}[vector["alg"]])
    assert _send(client, vector, headers={})[0] == 200  # no Checkpoint-Key header: the pin is the key
    assert _auditor_check(client, vector["kid_hex"], bytes.fromhex(vector["first_hex"]), vector["alg"]) == public


def test_unknown_malformed_and_ed25519_kids(client, vector):  # noqa: F811
    assert client.get("/checkpoint-keys/" + "ab" * 32).status_code == 404
    assert client.get("/checkpoint-keys/" + "ab" * 48).status_code == 404
    for bad in ("zz" * 32, "ab" * 31, "ab" * 33, "AB"):
        assert client.get(f"/checkpoint-keys/{bad}").status_code == 400
    _send(client, vector)
    assert client.get("/checkpoint-keys/" + vector["kid_hex"].upper()).status_code == 200  # case-insensitive


def test_a_key_registers_once_across_checkpoints(client, vector):  # noqa: F811
    assert _send(client, vector, "first")[0] == 200
    assert _send(client, vector, "follow_on")[0] == 200
    svc = router.get_service()
    assert svc.get_checkpoint_key(vector["kid_hex"]) == (vector["alg"], bytes.fromhex(vector["public_key_hex"]))


def test_a_refused_registration_keeps_no_key(client, vector):  # noqa: F811
    tampered = bytearray.fromhex(vector["first_hex"])
    tampered[-1] ^= 1
    resp = client.post("/checkpoints", content=bytes(tampered), headers=_key_header(vector["public_key_hex"]))
    assert resp.status_code == 401
    assert client.get("/checkpoint-keys/" + vector["kid_hex"]).status_code == 404
    other = _PRIVATE[vector["alg"]].from_seed_bytes(os.urandom(32)).public_key().public_bytes_raw().hex()
    assert _send(client, vector, headers=_key_header(other))[0] == 401  # a key that is not the kid's
    assert client.get("/checkpoint-keys/" + vector["kid_hex"]).status_code == 404


def test_a_resubmission_changes_no_key_whatever_its_header(client, vector):  # noqa: F811
    assert _send(client, vector)[0] == 200
    before = router.get_service().get_checkpoint_key(vector["kid_hex"])
    other = _PRIVATE[vector["alg"]].from_seed_bytes(os.urandom(32)).public_key().public_bytes_raw().hex()
    for headers in ({}, _key_header(other), _key_header(vector["public_key_hex"])):
        status, _ = _send(client, vector, headers=headers)
        assert status == 200  # answered from the earlier registration before any header is read
    assert router.get_service().get_checkpoint_key(vector["kid_hex"]) == before


@_IN_MEMORY_ONLY
def test_a_row_from_before_the_key_was_kept_is_404_until_the_key_registers_again(client, vector):  # noqa: F811
    assert _send(client, vector, "first")[0] == 200
    store = router.get_service()._store  # noqa: SLF001
    del store._checkpoint_keys[vector["kid_hex"]]  # a checkpoint registered before this change
    assert client.get("/checkpoint-keys/" + vector["kid_hex"]).status_code == 404
    assert _send(client, vector, "first")[0] == 200  # a replay writes nothing, as ever
    assert client.get("/checkpoint-keys/" + vector["kid_hex"]).status_code == 404
    assert _send(client, vector, "follow_on")[0] == 200  # a new registration under the same key
    assert client.get("/checkpoint-keys/" + vector["kid_hex"]).status_code == 200  # serves the older one too


@_IN_MEMORY_ONLY
def test_a_stored_key_that_is_not_its_kids_is_never_served(client, vector):  # noqa: F811
    assert _send(client, vector)[0] == 200
    store = router.get_service()._store  # noqa: SLF001
    alg, pub = store._checkpoint_keys[vector["kid_hex"]]  # noqa: SLF001
    store._checkpoint_keys[vector["kid_hex"]] = (alg, bytes([pub[0] ^ 1]) + pub[1:])  # noqa: SLF001
    assert client.get("/checkpoint-keys/" + vector["kid_hex"]).status_code == 500


def test_the_signed_read_carries_the_key_stored_for_that_record(client, vector):  # noqa: F811
    assert _send(client, vector)[0] == 200
    read = client.get(
        f"/checkpoints/{vector['log_id']}", headers={**signed_read_headers(_signer(vector), vector["log_id"]), **_key_header(vector["public_key_hex"])},
    )
    assert read.status_code == 200, read.text
    assert read.json()["key_b64url"] == _b64url(bytes.fromhex(vector["public_key_hex"]))


def test_the_read_key_is_looked_up_by_the_records_own_kid_not_the_authenticating_key():
    """After an enrollment rotation the key that authenticates a read is not the one an old
    record was verified under: the record's own key_id and key_alg pick the stored key."""
    svc = AnchorerService(store=InMemoryLogStore())
    old_alg, old_pub = -49, bytes(range(1, 9)) * 244  # 1952 bytes
    kid = ml_dsa_thumbprint(old_alg, old_pub).hex()
    svc._store.put_checkpoint_key(kid, old_alg, old_pub)  # noqa: SLF001
    new_kid = ml_dsa_thumbprint(-49, bytes(1952)).hex()
    svc._store.put_checkpoint_key(new_kid, -49, bytes(1952))  # noqa: SLF001
    assert router._stored_key_b64url(svc, {"key_id": kid, "key_alg": -49}) == _b64url(old_pub)  # noqa: SLF001
    assert router._stored_key_b64url(svc, {"key_id": new_kid, "key_alg": -49}) == _b64url(bytes(1952))  # noqa: SLF001
    assert router._stored_key_b64url(svc, {"key_id": "ab" * 32, "key_alg": None}) is None  # noqa: SLF001
    assert router._stored_key_b64url(svc, {"key_id": "cd" * 32, "key_alg": -49}) is None  # noqa: SLF001


def test_an_ed25519_checkpoint_has_no_stored_key(client):  # noqa: F811
    from .test_checkpoints_and_register_witness_host import _checkpoint_cose, _peaks_for

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    cose = _checkpoint_cose(key, log_id="ed-no-key/v1", mmr_size=10, new_peaks=_peaks_for("ed-no-key-10"))
    assert client.post("/checkpoints", content=cose).status_code == 200
    raw = key.public_key().public_bytes_raw().hex()
    assert client.get(f"/checkpoint-keys/{raw}").status_code == 404


# --- the stores ----------------------------------------------------------------------------------


def _stores(tmp_path):
    yield InMemoryLogStore()
    yield SqliteLogStore(str(tmp_path / "keys.db"))


def test_every_store_keeps_one_row_per_key_and_survives_a_prune(tmp_path):
    for store in _stores(tmp_path):
        assert store.get_checkpoint_key("ab" * 32) is None
        store.put_checkpoint_key("ab" * 32, -49, b"one")
        store.put_checkpoint_key("ab" * 32, -49, b"two")  # first write wins: the key is its kid's
        assert store.get_checkpoint_key("ab" * 32) == (-49, b"one")
        store.prune_statements_older_than(datetime.now(UTC) + timedelta(days=1))
        assert store.get_checkpoint_key("ab" * 32) == (-49, b"one")  # not the receipt cache


def test_the_sqlite_key_survives_a_reopen(tmp_path):
    path = str(tmp_path / "keys.db")
    SqliteLogStore(path).put_checkpoint_key("cd" * 32, -49, b"key")
    assert SqliteLogStore(path).get_checkpoint_key("cd" * 32) == (-49, b"key")


def test_a_rolled_back_section_keeps_no_key():
    store = InMemoryLogStore()
    with pytest.raises(RuntimeError), store.writer_lock():
        store.put_checkpoint_key("ef" * 32, -49, b"key")
        raise RuntimeError("the registration fails after the key was written")
    assert store.get_checkpoint_key("ef" * 32) is None


def test_the_key_comes_with_the_registration_in_one_service_call():
    svc = AnchorerService(store=InMemoryLogStore())
    case = VECTORS[0]
    cp = parse_and_verify_checkpoint_cose(
        bytes.fromhex(case["first_hex"]), submitted_key=bytes.fromhex(case["public_key_hex"])
    )
    assert cp["producer_key"] == bytes.fromhex(case["public_key_hex"])
    svc.witness_checkpoint(cp)
    assert svc.get_checkpoint_key(case["kid_hex"]) == (case["alg"], bytes.fromhex(case["public_key_hex"]))


def test_the_registration_policy_says_what_the_key_is_and_is_not():
    c = TestClient(create_app())
    policy = c.get("/transparency/registration-policy").json()
    text = str(policy)
    assert "checkpoint-keys" in text and "producer" in text


def test_a_read_waits_for_the_registration_that_is_writing_the_key():
    import threading

    svc = AnchorerService(store=InMemoryLogStore())
    pub = bytes(1952)
    kid = ml_dsa_thumbprint(-49, pub).hex()
    svc._store.put_checkpoint_key(kid, -49, pub)  # noqa: SLF001
    out = []
    with svc._lock:  # noqa: SLF001 - a registration in its section
        t = threading.Thread(target=lambda: out.append(svc.get_checkpoint_key(kid)))
        t.start()
        t.join(0.3)
        assert t.is_alive() and not out  # the read waits for the section to end
    t.join(5)
    assert out == [(-49, pub)]
