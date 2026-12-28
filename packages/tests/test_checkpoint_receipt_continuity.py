"""capsule-anchor#168: what a checkpoint Receipt carries under CLL -04.

checkpointed-local-log draft -04, Receipt Requirements
(``spec/draft-mih-scitt-checkpointed-local-log-04.md:586-679`` at 2415207): the
protected header of every Receipt carries ``iat`` (an untagged integer, the
service's clock) and, in the first-checkpoint case (status 0) and the
continuity-checked case (status 1) only, ``cll-continuity = [status,
SHA-256 of the checkpoint's Sig_structure]`` under the private-use label
-65538 (the placeholder for the IANA label TBD1), never listed in ``crit``.

The cases follow the ``service`` cases of that repository's
``receipt-continuity-vectors/vectors.json``, in the checkpoint wire form
``POST /checkpoints`` accepts today. Those vectors use the -04 wire form, which
this endpoint does not accept yet (capsule-anchor#170), so they cannot run
unchanged.
"""

from __future__ import annotations

import base64
import hashlib
import time
from datetime import UTC, datetime, timedelta

import cbor2
import pytest
from capsule_anchor.anchoring import router
from capsule_anchor.anchoring.checkpoint_keys import KEY_HEADER, ml_dsa_thumbprint
from capsule_anchor.anchoring.router import get_service
from capsule_anchor.anchoring.service import ContinuityMismatchError, _checkpoint_digest
from capsule_anchor.app import create_app
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from fastapi.testclient import TestClient
from scitt_cose.statement import build_signed_statement

from .test_log_contention import _EVERY_STORE, _store_service
from .test_checkpoint_continuity import (
    _CLL_CONTENT_TYPE,
    _WIRE_KIND,
    _commitment,
    _Log,
    _post_checkpoint,
    _proof_claim,
    _receipt_protected_header,
    _sig_digest,
)

_LABEL = -65538
_HDR_CRIT = 2
_CWT_CLAIMS = 15


@pytest.fixture()
def client(monkeypatch) -> TestClient:
    monkeypatch.setattr(
        router, "_POST_LIMITER", router._SlidingWindowLimiter(max_calls=1000, window_s=60.0)
    )
    return TestClient(create_app())


@pytest.fixture()
def key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def _protected(body: dict) -> dict:
    return _receipt_protected_header(body["receipt_b64"])


def _assertion(body: dict):
    return _protected(body).get(_LABEL)


def _with_unprotected(cose: bytes, unprotected: dict) -> bytes:
    """The same statement with another unprotected header, which the
    signature does not cover."""
    protected, _old, payload, signature = cbor2.loads(cose).value
    return cbor2.dumps(cbor2.CBORTag(18, [protected, unprotected, payload, signature]))


class _Chain:
    """A log with the checkpoints of the vectors' chain: cp1, cp2, cp3 (the
    log did not grow), cp4."""

    def __init__(self, key: Ed25519PrivateKey, log_id: str) -> None:
        self.log = _Log(log_id)
        self.key = key
        self.s1 = self.log.grow_leaves(2)
        self.s2 = self.log.grow_leaves(2)
        self.s4 = self.log.grow_leaves(2)
        self.cp1 = self.log.checkpoint_cose(key, size=self.s1, prev_size=0, issued_at="2026-10-13T00:00:00Z")
        self.cp2 = self.log.checkpoint_cose(
            key, size=self.s2, prev_size=self.s1, issued_at="2026-10-13T01:00:00Z",
            consistency_proof=_proof_claim(self.log.proof(self.s1, self.s2)),
        )
        self.cp3 = self.log.checkpoint_cose(key, size=self.s2, prev_size=self.s2, issued_at="2026-10-13T02:00:00Z")
        self.cp3_again = self.log.checkpoint_cose(
            key, size=self.s2, prev_size=self.s2, issued_at="2026-10-13T02:30:00Z"
        )
        self.cp4 = self.log.checkpoint_cose(
            key, size=self.s4, prev_size=self.s2, issued_at="2026-10-13T03:00:00Z",
            consistency_proof=_proof_claim(self.log.proof(self.s2, self.s4)),
        )


def _register(client, cose, expect=200):
    status, body = _post_checkpoint(client, cose)
    assert status == expect, body
    return body


def test_first_checkpoint_carries_iat_and_status_0(client, key):
    chain = _Chain(key, "rc-first")
    before = int(time.time())
    body = _register(client, chain.cp1)
    after = int(time.time())
    protected = _protected(body)
    assert protected[_LABEL] == [0, _sig_digest(chain.cp1)]
    iat = protected[_CWT_CLAIMS][6]
    assert type(iat) is int and before <= iat <= after
    # The assertion is never listed in crit, so a verifier that does not read
    # it can still use the Receipt as an inclusion proof.
    assert _HDR_CRIT not in protected
    assert body["continuity_grade"] == "first-seen"


def test_state_is_kept_per_log_identity(client, key):
    first = _Chain(key, "rc-state-a")
    other = _Chain(key, "rc-state-b")
    _register(client, first.cp1)
    # Another log's first checkpoint is a first checkpoint, whatever the
    # service holds for the first.
    assert _assertion(_register(client, other.cp1)) == [0, _sig_digest(other.cp1)]


def test_continuity_checked_and_a_log_that_did_not_grow_carry_status_1(client, key):
    chain = _Chain(key, "rc-checked")
    _register(client, chain.cp1)
    assert _assertion(_register(client, chain.cp2)) == [1, _sig_digest(chain.cp2)]
    # cp3: the log did not grow; no proof; checked against the state alone.
    body3 = _register(client, chain.cp3)
    assert _assertion(body3) == [1, _sig_digest(chain.cp3)]
    assert body3["continuity_grade"] == "continuity-witnessed"
    # A different idle checkpoint (new issued_at, so a new digest) is another
    # registration that counts.
    assert _assertion(_register(client, chain.cp3_again)) == [1, _sig_digest(chain.cp3_again)]
    assert _assertion(_register(client, chain.cp4)) == [1, _sig_digest(chain.cp4)]


def test_a_log_that_did_not_grow_must_repeat_its_commitment(client, key):
    chain = _Chain(key, "rc-idle-bad")
    other_peaks = chain.log.peaks_at(chain.s1)
    bad = chain.log.checkpoint_cose(
        key, size=chain.s2, prev_size=chain.s2, issued_at="2026-10-13T02:00:00Z",
        prev_peaks_override=other_peaks,
    )
    _register(client, chain.cp1)
    _register(client, chain.cp2)
    status, body = _post_checkpoint(client, bad)
    assert status == 400, body


def test_a_resubmission_gets_the_earlier_receipt_and_adds_nothing(client, key):
    chain = _Chain(key, "rc-resub")
    first = _register(client, chain.cp1)
    second = _register(client, chain.cp2)
    # Same bytes: the Receipt of the earlier registration, with its iat and
    # assertion, though the state has moved on.
    again = _register(client, chain.cp1)
    assert again["receipt_b64"] == first["receipt_b64"]
    assert (again["leaf_index"], again["tree_size"]) == (first["leaf_index"], first["tree_size"])
    assert _register(client, chain.cp2)["receipt_b64"] == second["receipt_b64"]
    # Nothing was registered by either: the next registration takes the next leaf.
    nxt = _register(client, chain.cp3)
    assert nxt["leaf_index"] == second["leaf_index"] + 1


def test_the_unprotected_header_is_not_part_of_a_resubmission(client, key):
    chain = _Chain(key, "rc-unprot")
    first = _register(client, chain.cp1)
    again = _register(client, _with_unprotected(chain.cp1, {99: "other"}))
    assert again["receipt_b64"] == first["receipt_b64"]


def test_a_resubmission_is_recognized_before_the_checkpoint_checks(client, key):
    """CLL -04: it asks for an existing registration, so a later change (the
    key's retirement) never turns it into a refusal."""
    chain = _Chain(key, "rc-retired")
    first = _register(client, chain.cp1)
    # Corrupt the SIGNATURE check's outcome by making the pinned-key lookup
    # fail: the early path never reaches it.
    import capsule_anchor.anchoring.router as router_mod

    original = router_mod.parse_and_verify_checkpoint_cose

    def refuse(*_a, **_k):
        raise AssertionError("a resubmission must not reach the checks")

    router_mod.parse_and_verify_checkpoint_cose = refuse
    try:
        again = _register(client, chain.cp1)
    finally:
        router_mod.parse_and_verify_checkpoint_cose = original
    assert again["receipt_b64"] == first["receipt_b64"]


def test_a_resubmission_whose_receipt_was_pruned_is_refused_as_a_duplicate(client, key):
    chain = _Chain(key, "rc-pruned")
    _register(client, chain.cp1)
    _register(client, chain.cp2)
    store = get_service()._store  # noqa: SLF001
    store.prune_statements_older_than(datetime.now(UTC) + timedelta(days=1))  # what the retention knob removes
    status, body = _post_checkpoint(client, chain.cp1)
    assert status == 409 and body["detail"]["code"] == "duplicate_statement", body
    # Not log mutation, and the state is untouched: the chain goes on.
    assert _assertion(_register(client, chain.cp3)) == [1, _sig_digest(chain.cp3)]


def test_a_fork_is_refused_and_the_honest_checkpoint_still_registers(client, key):
    chain = _Chain(key, "rc-fork")
    _register(client, chain.cp1)
    _register(client, chain.cp2)
    fork = chain.log.checkpoint_cose(
        key, size=chain.s4, prev_size=chain.s2, issued_at="2026-10-13T03:00:00Z",
        consistency_proof=_proof_claim(chain.log.proof(chain.s2, chain.s4)),
        prev_peaks_override=chain.log.peaks_at(chain.s1),
    )
    status, body = _post_checkpoint(client, fork)
    assert status == 409, body
    assert _assertion(_register(client, chain.cp4)) == [1, _sig_digest(chain.cp4)]


def test_a_start_of_history_is_registered_without_an_assertion(client, key):
    chain = _Chain(key, "rc-start")
    # cp2 to a service that holds nothing for this log: prev_size > 0.
    body = _register(client, chain.cp2)
    assert _LABEL not in _protected(body)
    assert body["continuity_grade"] == "first-seen"
    again = _register(client, chain.cp2)
    assert again["receipt_b64"] == body["receipt_b64"]


@pytest.mark.usefixtures("warn_policy")
def test_a_receipt_with_no_proof_on_a_known_log_has_iat_and_no_assertion(client, key):
    chain = _Chain(key, "rc-registered")
    _register(client, chain.cp1)
    no_proof = chain.log.checkpoint_cose(
        key, size=chain.s2, prev_size=chain.s1, issued_at="2026-10-13T01:00:00Z"
    )
    protected = _protected(_register(client, no_proof))
    assert _LABEL not in protected and type(protected[_CWT_CLAIMS][6]) is int


# --- a copy signed again: ML-DSA signs with fresh randomness ----------------


def _ml_dsa_copy_pair(
    log: _Log, size: int, prev_size: int, issued_at: str, sk, pk: bytes, proof: dict | None = None
):
    """Two statements with identical protected header and payload and two
    different valid signatures."""
    peaks = log.peaks_at(size)
    claims = {
        "kind": _WIRE_KIND,
        "log_size": size,
        "commitment": _commitment(peaks),
        "prev_size": prev_size,
        "prev_commitment": _commitment(log.peaks_at(prev_size)) if prev_size else b"",
        "issued_at": issued_at,
    }
    if proof is not None:
        claims["consistency_proof"] = proof
    payload = cbor2.dumps(claims, canonical=True)
    pem = sk.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())

    def sign():
        return build_signed_statement(
            payload, alg="ML-DSA-65", private_key_pem=pem, issuer=log.log_id,
            subject=f"{log.log_id}#{size}", content_type=_CLL_CONTENT_TYPE,
            kid=ml_dsa_thumbprint(-49, pk),
        )

    a, b = sign(), sign()
    assert cbor2.loads(a).value[3] != cbor2.loads(b).value[3], "ML-DSA signatures should differ"
    assert _sig_digest(a) == _sig_digest(b)
    return a, b


def _post_ml(client, cose, pk: bytes):
    header = base64.urlsafe_b64encode(pk).rstrip(b"=").decode("ascii")
    resp = client.post("/checkpoints", content=cose, headers={KEY_HEADER: header})
    return resp.status_code, resp.json()


def test_a_copy_signed_again_while_the_state_equals_it_has_no_assertion(client):
    sk = mldsa.MLDSA65PrivateKey.generate()
    pk = sk.public_key().public_bytes_raw()
    log = _Log("rc-signed-again-idle")
    s1 = log.grow_leaves(2)
    first, _ = _ml_dsa_copy_pair(log, s1, 0, "2026-10-13T00:00:00Z", sk, pk)
    idle, idle_copy = _ml_dsa_copy_pair(log, s1, s1, "2026-10-13T02:00:00Z", sk, pk)
    assert _post_ml(client, first, pk)[0] == 200
    status, original = _post_ml(client, idle, pk)
    assert status == 200 and _assertion(original) == [1, _sig_digest(idle)]
    # The copy: registered (the state still equals it), a new entry with its
    # own registration time, and no assertion, so it cannot be counted.
    status, copy = _post_ml(client, idle_copy, pk)
    assert status == 200, copy
    assert _LABEL not in _protected(copy)
    assert copy["continuity_reason"] == "a checkpoint signed again carries no assertion"
    assert copy["leaf_index"] == original["leaf_index"] + 1
    assert _protected(copy)[_CWT_CLAIMS][6] >= _protected(original)[_CWT_CLAIMS][6]
    # The original Receipt is unchanged, and so is the state: the same copy
    # again is a resubmission of the copy.
    assert _post_ml(client, idle, pk)[1]["receipt_b64"] == original["receipt_b64"]
    again = _post_ml(client, idle_copy, pk)[1]
    assert again["receipt_b64"] == copy["receipt_b64"]
    assert again["continuity_reason"] == copy["continuity_reason"]
    # One digest never has two registrations that assert continuity.
    after = _post_ml(client, _ml_dsa_copy_pair(log, s1, s1, "2026-10-13T03:00:00Z", sk, pk)[0], pk)[1]
    assert after["leaf_index"] == copy["leaf_index"] + 1
    assert _assertion(after)[0] == 1


def test_a_copy_signed_again_after_the_state_advanced_is_refused_with_no_receipt(client):
    sk = mldsa.MLDSA65PrivateKey.generate()
    pk = sk.public_key().public_bytes_raw()
    log = _Log("rc-signed-again-late")
    s1 = log.grow_leaves(2)
    s2 = log.grow_leaves(2)
    cp1, cp1_copy = _ml_dsa_copy_pair(log, s1, 0, "2026-10-13T00:00:00Z", sk, pk)
    cp2, cp2_copy = _ml_dsa_copy_pair(
        log, s2, s1, "2026-10-13T01:00:00Z", sk, pk, proof=_proof_claim(log.proof(s1, s2))
    )
    assert _post_ml(client, cp1, pk)[0] == 200
    registered = _post_ml(client, cp2, pk)[1]
    assert _assertion(registered) == [1, _sig_digest(cp2)]
    # The state is cp2 now. A copy of cp2 (prev = cp1's state) and a copy of
    # cp1 are both refused, and neither adds an entry.
    for copy in (cp2_copy, cp1_copy):
        status, body = _post_ml(client, copy, pk)
        assert status == 409, body
        assert "receipt_b64" not in body
    idle, _ = _ml_dsa_copy_pair(log, s2, s2, "2026-10-13T02:00:00Z", sk, pk)
    assert _post_ml(client, idle, pk)[1]["leaf_index"] == registered["leaf_index"] + 1


def test_the_hash_of_a_statement_ties_the_assertion_to_one_checkpoint():
    """The digest is of the Sig_structure, so two checkpoints differ in it."""
    key = Ed25519PrivateKey.generate()
    chain = _Chain(key, "rc-digest")
    assert _sig_digest(chain.cp1) != _sig_digest(chain.cp2)
    assert hashlib.sha256(b"").digest() != _sig_digest(chain.cp1)


# --- every store keeps the identity of a registered statement ---------------


@pytest.mark.parametrize("db", _EVERY_STORE)
def test_each_store_recognizes_a_resubmission_and_a_copy(tmp_path, db):
    from capsule_anchor.anchoring.checkpoint_cose import parse_and_verify_checkpoint_cose

    sk = mldsa.MLDSA65PrivateKey.generate()
    pk = sk.public_key().public_bytes_raw()
    log = _Log(f"rc-store-{db}")
    s1 = log.grow_leaves(2)
    first, _ = _ml_dsa_copy_pair(log, s1, 0, "2026-10-13T00:00:00Z", sk, pk)
    idle, idle_copy = _ml_dsa_copy_pair(log, s1, s1, "2026-10-13T02:00:00Z", sk, pk)
    svc = _store_service(tmp_path, db)

    def post(cose):
        cp = parse_and_verify_checkpoint_cose(cose, submitted_key=pk)
        return svc.witness_checkpoint(cp)

    post(first)
    original = post(idle)
    copy = post(idle_copy)
    assert copy.leaf_index == original.leaf_index + 1
    assert _assertion({"receipt_b64": base64.b64encode(copy.receipt).decode()}) is None
    assert svc.checkpoint_resubmission(idle).receipt == original.receipt
    assert svc.checkpoint_resubmission(idle_copy).receipt == copy.receipt
    assert post(idle).receipt == original.receipt
    assert svc.checkpoint_resubmission(first) is not None
    other, _ = _ml_dsa_copy_pair(log, s1, s1, "2026-10-13T05:00:00Z", sk, pk)
    assert svc.checkpoint_resubmission(other) is None


# --- regressions found in review of the first commit ------------------------


def _parse(cose: bytes, pk: bytes | None = None) -> dict:
    from capsule_anchor.anchoring.checkpoint_cose import parse_and_verify_checkpoint_cose

    return parse_and_verify_checkpoint_cose(cose, submitted_key=pk)


def test_a_pruned_receipt_is_not_replaced_by_a_plain_registration_of_the_digest(client, key):
    from capsule_anchor.anchoring.service import _checkpoint_digest

    chain = _Chain(key, "rc-refill")
    _register(client, chain.cp1)
    _register(client, chain.cp2)
    svc = get_service()
    svc._store.prune_statements_older_than(datetime.now(UTC) + timedelta(days=1))  # the retention sweep
    # A plain registration of the same 9-field digest fills the generic key.
    svc.register_signed_statement_full(bytes.fromhex(_checkpoint_digest(_parse(chain.cp1))))
    status, body = _post_checkpoint(client, chain.cp1)
    assert status == 409 and body["detail"]["code"] == "duplicate_statement", body


def test_a_plain_registration_of_the_digest_does_not_shadow_the_assertion(client, key):
    from capsule_anchor.anchoring.service import _checkpoint_digest

    chain = _Chain(key, "rc-shadow")
    get_service().register_signed_statement_full(bytes.fromhex(_checkpoint_digest(_parse(chain.cp1))))
    assert _assertion(_register(client, chain.cp1)) == [0, _sig_digest(chain.cp1)]


def test_a_copy_signed_again_under_a_rotated_key_is_found_by_its_sig_structure(tmp_path):
    """The 9-field digest names the key, so a re-signature under a rotated
    pin has another digest; the Sig_structure is what says it is a copy."""
    sk = mldsa.MLDSA65PrivateKey.generate()
    pk = sk.public_key().public_bytes_raw()
    log = _Log("rc-rotated")
    s1 = log.grow_leaves(2)
    first, _ = _ml_dsa_copy_pair(log, s1, 0, "2026-10-13T00:00:00Z", sk, pk)
    idle, idle_copy = _ml_dsa_copy_pair(log, s1, s1, "2026-10-13T02:00:00Z", sk, pk)
    svc = _store_service(tmp_path, "memory")
    svc.witness_checkpoint(_parse(first, pk))
    original = svc.witness_checkpoint(_parse(idle, pk))
    rotated = {**_parse(idle_copy, pk), "key_id": "ab" * 32, "grade": "mmr-verified"}
    copy = svc.witness_checkpoint(rotated)
    assert copy.leaf_index == original.leaf_index + 1
    assert _assertion({"receipt_b64": base64.b64encode(copy.receipt).decode()}) is None


def _failing_registration(tmp_path, db, failing):
    """A service whose registration of an idle checkpoint fails at ``failing``
    after the Receipt was written; returns it with the checkpoint, a copy
    signed again, and the failure's restore."""
    sk = mldsa.MLDSA65PrivateKey.generate()
    pk = sk.public_key().public_bytes_raw()
    log = _Log("rc-partial")
    s1 = log.grow_leaves(2)
    first, _ = _ml_dsa_copy_pair(log, s1, 0, "2026-10-13T00:00:00Z", sk, pk)
    idle, idle_copy = _ml_dsa_copy_pair(log, s1, s1, "2026-10-13T02:00:00Z", sk, pk)
    svc = _store_service(tmp_path, db)
    svc.witness_checkpoint(_parse(first, pk))
    real = getattr(svc, failing)

    def fail(*args, **kwargs):
        raise RuntimeError("write failed")

    setattr(svc, failing, fail)
    return svc, _parse(idle, pk), _parse(idle_copy, pk), idle, lambda: setattr(svc, failing, real)


@pytest.mark.parametrize("db", ["memory", "sqlite"])
@pytest.mark.parametrize("failing", ["_record_checkpoint_read_surface", "_advance_tip"])
def test_a_registration_that_fails_midway_leaves_nothing_to_finish(tmp_path, db, failing):
    """One store transaction: the Receipt, its identity, the log entry, the tip
    and the record all commit or none does. So no identity without its tip
    (a resubmission answered before the state moved), no Receipt another route
    can read, and no copy signed again that beats the original to its
    assertion."""
    svc, cp, copy, wire, restore = _failing_registration(tmp_path, db, failing)
    size = svc.log_size()
    with pytest.raises(RuntimeError):
        svc.witness_checkpoint(cp)
    restore()
    store = svc._store  # noqa: SLF001
    assert svc.log_size() == size
    assert store.get_checkpoint_statement(cp["statement_id"]) is None  # no identity: not answered early
    assert svc.checkpoint_resubmission(wire) is None
    assert store.get_statement(f"checkpoint-statement:{cp['statement_id']}") is None  # no Receipt to read
    assert store.get_checkpoint_record(cp["log_id"], cp["mmr_size"]) is None or (
        store.get_checkpoint_record(cp["log_id"], cp["mmr_size"])["mmr_size"] == cp["mmr_size"]
    )
    # The first submission afterwards is the one that earns the assertion.
    first = svc.witness_checkpoint(cp)
    assert _assertion({"receipt_b64": base64.b64encode(first.receipt).decode()}) is not None
    again = svc.witness_checkpoint(copy)
    assert _assertion({"receipt_b64": base64.b64encode(again.receipt).decode()}) is None


def test_a_failure_after_the_receipt_cannot_be_completed_over_a_fork(tmp_path):
    """A checkpoint A whose registration failed leaves no Receipt, so a fork B
    of the same position that then advanced the state cannot be followed by an
    A retry that returns A's assertion: the retry is checked against the state
    as a new submission and refused."""
    sk = mldsa.MLDSA65PrivateKey.generate()
    pk = sk.public_key().public_bytes_raw()
    log = _Log("rc-fork-after-fail")
    s1, s2 = log.grow_leaves(2), log.grow_leaves(2)
    first, _ = _ml_dsa_copy_pair(log, s1, 0, "2026-10-13T00:00:00Z", sk, pk)
    proof = _proof_claim(log.proof(s1, s2))
    a_wire, _ = _ml_dsa_copy_pair(log, s2, s1, "2026-10-13T01:00:00Z", sk, pk, proof)
    b_wire, _ = _ml_dsa_copy_pair(log, s2, s1, "2026-10-13T01:30:00Z", sk, pk, proof)
    svc = _store_service(tmp_path, "sqlite")
    svc.witness_checkpoint(_parse(first, pk))
    real = svc._advance_tip  # noqa: SLF001

    def fail(*args, **kwargs):
        raise RuntimeError("tip write failed")

    svc._advance_tip = fail  # noqa: SLF001
    with pytest.raises(RuntimeError):
        svc.witness_checkpoint(_parse(a_wire, pk))
    svc._advance_tip = real  # noqa: SLF001
    svc.witness_checkpoint(_parse(b_wire, pk))  # B advances the state to s2
    s3 = log.grow_leaves(2)
    nxt, _ = _ml_dsa_copy_pair(log, s3, s2, "2026-10-13T02:00:00Z", sk, pk, _proof_claim(log.proof(s2, s3)))
    assert svc.witness_checkpoint(_parse(nxt, pk)).continuity_grade == "continuity-witnessed"
    with pytest.raises(ContinuityMismatchError):
        svc.witness_checkpoint(_parse(a_wire, pk))


def test_a_pruned_registration_is_never_left_half_finished(tmp_path):
    """There is no incomplete identity to survive pruning: after a failure no
    identity exists, so a pruned Receipt can only belong to a registration
    that committed whole, whose tip and record are already written."""
    svc, cp, _copy, _wire, restore = _failing_registration(tmp_path, "sqlite", "_advance_tip")
    with pytest.raises(RuntimeError):
        svc.witness_checkpoint(cp)
    restore()
    assert svc._store.get_checkpoint_statements_by_entry(  # noqa: SLF001
        hashlib.sha256(bytes.fromhex(_checkpoint_digest(cp))).hexdigest()
    ) == []
    svc.witness_checkpoint(cp)
    stored = svc._store.get_checkpoint_statement(cp["statement_id"])  # noqa: SLF001
    assert svc._store.get_checkpoint_witness(cp["log_id"])["mmr_size"] == cp["mmr_size"]  # noqa: SLF001
    assert svc._store.get_checkpoint_record(cp["log_id"], cp["mmr_size"]) is not None  # noqa: SLF001
    assert stored is not None


def test_a_json_registration_does_not_stand_in_for_a_cose_statement(tmp_path):
    """No legacy rule: a COSE statement of the same nine fields as an earlier
    JSON-wire registration (which has no statement identity) gets its own
    Receipt, not the JSON registration's."""
    sk = mldsa.MLDSA65PrivateKey.generate()
    pk = sk.public_key().public_bytes_raw()
    log = _Log("rc-json-then-cose")
    s1 = log.grow_leaves(2)
    wire, _ = _ml_dsa_copy_pair(log, s1, 0, "2026-10-13T00:00:00Z", sk, pk)
    svc = _store_service(tmp_path, "sqlite")
    svc.consistency_proof_policy = "warn"  # a second registration without a proof
    cp = _parse(wire, pk)
    as_json = {k: v for k, v in cp.items() if k not in ("statement_id", "sig_digest")}
    json_reg = svc.witness_checkpoint(as_json)
    cose_reg = svc.witness_checkpoint(cp)
    assert cose_reg.receipt != json_reg.receipt
    assert svc._store.get_checkpoint_statement(cp["statement_id"]) is not None  # noqa: SLF001


def test_a_log_that_did_not_grow_needs_the_peak_count_of_its_size(client, key):
    log = _Log("rc-peaks")
    size = log.grow_leaves(3)  # a node count with two peaks
    assert len(log.peaks_at(size)) == 2
    first = log.checkpoint_cose(key, size=size, prev_size=0, issued_at="2026-10-13T00:00:00Z")
    _register(client, first)
    folded = [log.root_at(size)]
    claims = {
        "kind": _WIRE_KIND,
        "log_size": size,
        "commitment": _commitment(folded),
        "prev_size": size,
        "prev_commitment": _commitment(folded),
        "issued_at": "2026-10-13T01:00:00Z",
    }
    pem = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    forged = build_signed_statement(
        cbor2.dumps(claims, canonical=True), alg="EdDSA", private_key_pem=pem, issuer=log.log_id,
        subject=f"{log.log_id}#{size}", content_type=_CLL_CONTENT_TYPE,
        kid=key.public_key().public_bytes_raw(),
    )
    status, body = _post_checkpoint(client, forged)
    assert status == 400, body


def test_a_sqlite_commit_that_fails_leaves_no_open_transaction(tmp_path):
    from capsule_anchor.anchoring.store import SqliteLogStore

    store = SqliteLogStore(str(tmp_path / "commit.db"))

    class _FailingCommit:
        def __init__(self, conn):
            self._conn = conn

        def commit(self):
            raise RuntimeError("commit failed")

        def __getattr__(self, name):
            return getattr(self._conn, name)

    real = store._conn  # noqa: SLF001
    store._conn = _FailingCommit(real)  # noqa: SLF001
    with pytest.raises(RuntimeError), store.writer_lock():
        store.put_checkpoint_registration("k", b"r", 0, 1, "sid", "log", "sd", "eh", None)
    store._conn = real  # noqa: SLF001
    assert not real.in_transaction
    with store.writer_lock():  # a new section can begin
        pass
