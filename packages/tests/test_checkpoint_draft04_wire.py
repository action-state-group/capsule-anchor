# SPDX-License-Identifier: Apache-2.0
"""capsule-anchor#170 and #171: the CLL draft -04 checkpoint wire form, and the
peak count of a native checkpoint's commitments.

``vectors/receipt-continuity-vectors.json`` is checkpointed-local-log's
``receipt-continuity-vectors/vectors.json`` at 83fc039, byte for byte (SHA-256
7925aae88865dc5ee33abd08dca970ae1d96238db70fcadd2e2269e5787bb777). Its
``service`` cases are replayed here, unchanged, through ``POST /checkpoints``.
Those checkpoints use the -04 form: no content type, ``sub`` =
``iss + "/logs/N"``, commitments as concatenated peaks, ``consistency_proof`` as
a bstr (draft -04, "The Checkpoint" and "Checking a Checkpoint").
"""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

import cbor2
import pytest
from capsule_anchor.anchoring import router, service
from capsule_anchor.anchoring.checkpoint_cose import (
    NotACheckpointError,
    parse_and_verify_checkpoint_cose,
)
from capsule_anchor.anchoring.service import AnchorerService
from capsule_anchor.anchoring.router import configure_submitters
from capsule_anchor.anchoring.submitters import ACCUMULATOR_NATIVE_MMR, SubmitterAllowlist
from capsule_anchor.app import create_app
from cll.checkpoint.core import peaks as mmr_peaks
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from scitt_cose.cose_sign1 import sign_sign1
from scitt_cose.statement import CWT_ISS, CWT_SUB, HDR_CWT_CLAIMS

from .test_checkpoint_continuity import _CLL_CONTENT_TYPE, _post_checkpoint, _receipt_protected_header
from .test_checkpoints_and_register_witness_host import _enroll, _pem, key  # noqa: F401 -- fixture

_VECTORS = json.loads((Path(__file__).parent / "vectors" / "receipt-continuity-vectors.json").read_text())
_LABEL = -65538
_CWT_CLAIMS = 15
_IAT = 6


def _cose(name: str) -> bytes:
    return bytes.fromhex(_VECTORS["checkpoints"][name]["cose_hex"])


@pytest.fixture()
def client(monkeypatch) -> TestClient:
    monkeypatch.setattr(
        router, "_POST_LIMITER", router._SlidingWindowLimiter(max_calls=1000, window_s=60.0)
    )
    return TestClient(create_app())


def _protected(body: dict) -> dict:
    return _receipt_protected_header(body["receipt_b64"])


def test_the_service_cases_of_the_receipt_continuity_vectors_run_unchanged(client, monkeypatch):
    """Every submission of the vectors' ``service`` sequence, to two services:
    registered or not, the Receipt's ``iat`` and ``cll-continuity``, the leaf it
    sits at, and nothing appended by a resubmission or a refusal."""
    services = {name: AnchorerService() for name in ("ts-a", "ts-b")}
    first_receipt: dict[tuple, str] = {}
    for i, sub in enumerate(_VECTORS["service"]):
        svc = services[sub["service"]]
        monkeypatch.setattr(router, "_SERVICE", svc)
        monkeypatch.setattr(
            service, "_now", lambda at=sub["submitted_at"]: datetime.fromtimestamp(at, UTC)
        )
        before = svc.log_size()
        status, body = _post_checkpoint(client, _cose(sub["checkpoint"]))
        label = f"#{i} {sub['service']} {sub['checkpoint']} ({sub['case']})"
        digest = bytes.fromhex(_VECTORS["checkpoints"][sub["checkpoint"]]["digest"])
        if sub["receipt"] is None:
            # A refusal: no Receipt, nothing appended.
            assert status == 409, (label, body)
            assert svc.log_size() == before, label
            continue
        assert status == 200, (label, body)
        want = sub["receipt"]
        protected = _protected(body)
        assert protected[_CWT_CLAIMS][_IAT] == want["iat"], label
        if want["status"] is None:
            assert _LABEL not in protected, label
        else:
            assert protected[_LABEL] == [want["status"], digest], label
        assert body["leaf_index"] == want["leaf_index"], label
        # A registration adds exactly one entry; a resubmission none.
        assert svc.log_size() == before + (1 if sub["registered"] else 0), label
        # A resubmission is the same protected, payload and signature byte strings (the vectors'
        # README); the unprotected header, and so the vector's name for it, does not matter.
        protected, _unprotected, payload, signature = cbor2.loads(_cose(sub["checkpoint"])).value
        key_ = (sub["service"], protected, payload, signature)
        if sub["registered"]:
            first_receipt[key_] = body["receipt_b64"]
        elif sub["case"] == "resubmission":
            # The original Receipt, byte for byte: of the same signing act (same Sig_structure
            # digest), whatever the unprotected header or the name the vectors give it.
            assert body["receipt_b64"] == first_receipt[key_], label


# --- the -04 form, built by hand ------------------------------------------------


def _node(seed: str) -> bytes:
    return hashlib.sha256(seed.encode()).digest()


def _concat(seed: str, size: int) -> bytes:
    try:
        count = len(mmr_peaks(size))
    except Exception:  # noqa: BLE001 -- a size that is not an MMR size has no peak count
        count = 1
    return b"".join(_node(f"{seed}-{i}") for i in range(count))


def _stmt(
    key_: Ed25519PrivateKey,
    claims: dict,
    *,
    iss: str = "https://p.example",
    sub: str = "https://p.example/logs/1",
    content_type: str | None = None,
) -> bytes:
    protected: dict = {HDR_CWT_CLAIMS: {CWT_ISS: iss, CWT_SUB: sub}, 4: key_.public_key().public_bytes_raw()}
    if content_type is not None:
        protected[3] = content_type
    return sign_sign1(
        cbor2.dumps(claims, canonical=True),
        alg="EdDSA",
        private_key_pem=_pem(key_),
        protected=protected,
        unprotected={},
    )


def _first(size: int = 4, **over) -> dict:
    claims = {
        "kind": "cll-checkpoint",
        "log_size": size,
        "commitment": _concat("c", size),
        "prev_size": 0,
        "prev_commitment": b"",
        "issued_at": "2026-10-13T00:00:00Z",
    }
    claims.update(over)
    return claims


def test_a_checkpoint_without_a_content_type_or_with_ours_is_accepted(key):  # noqa: F811
    for ct in (None, _CLL_CONTENT_TYPE):
        got = parse_and_verify_checkpoint_cose(_stmt(key, _first(), content_type=ct))
        assert got["draft04"] is True
        assert got["log_id"] == "https://p.example/logs/1"
        assert got["issuer"] == "https://p.example"


def test_any_other_content_type_is_refused(key):  # noqa: F811
    with pytest.raises(NotACheckpointError, match="content_type"):
        parse_and_verify_checkpoint_cose(_stmt(key, _first(), content_type="application/json"))


@pytest.mark.parametrize(
    "sub",
    [
        "https://p.example",  # the CLL -02 form: still accepted
        "https://p.example#4",  # the pre-02 form: still accepted
        "https://p.example/logs/7",
        "https://p.example/logs/0",
    ],
)
def test_the_subject_forms_that_are_accepted(key, sub):  # noqa: F811
    got = parse_and_verify_checkpoint_cose(_stmt(key, _first(), sub=sub))
    # Only a /logs/<N> subject names a log of its own; the older forms stay the issuer.
    assert got["log_id"] == (sub if "/logs/" in sub else "https://p.example")
    assert got["issuer"] == "https://p.example"


@pytest.mark.parametrize(
    "sub",
    [
        "https://p.example/logs/",
        "https://p.example/logs/x",
        "https://p.example/logs/1/2",
        "https://p.example/log/1",
        "https://other.example/logs/1",
        "https://p.example#5",
        "",
    ],
)
def test_other_subjects_are_refused(key, sub):  # noqa: F811
    with pytest.raises(NotACheckpointError, match="subject"):
        parse_and_verify_checkpoint_cose(_stmt(key, _first(), sub=sub))


def test_the_state_of_two_logs_of_one_issuer_is_kept_apart(client, key):  # noqa: F811
    one = _stmt(key, _first(), sub="https://p.example/logs/1")
    two = _stmt(key, _first(), sub="https://p.example/logs/2")
    for cose in (one, two):
        status, body = _post_checkpoint(client, cose)
        assert status == 200, body
        # Each is its log's first checkpoint, whatever the service holds for the other.
        assert body["continuity_grade"] == "first-seen"
    for log in ("https://p.example/logs/1", "https://p.example/logs/2"):
        got = client.get(f"/checkpoints/{log}")
        assert got.status_code == 200, got.text
        assert got.json()["log_id"] == log


def test_a_sub_log_of_an_enrolled_issuer_is_enrolled_and_rate_limited_as_the_issuer(client, key):  # noqa: F811
    _enroll(
        client,
        log_id="https://p.example",
        pubkey=key.public_key().public_bytes_raw(),
        accumulator=ACCUMULATOR_NATIVE_MMR,
        rate_limit_per_min=1,
    )
    status, body = _post_checkpoint(client, _stmt(key, _first(), sub="https://p.example/logs/1"))
    assert status == 200, body
    assert body["grade"] is not None
    # The issuer's budget is one a minute, whichever of its logs the checkpoint is for.
    status, body = _post_checkpoint(client, _stmt(key, _first(), sub="https://p.example/logs/2"))
    assert status == 429, body


def test_no_issuer_can_take_the_log_key_of_an_enrolled_submitters_log(client, key):  # noqa: F811
    _enroll(
        client,
        log_id="https://p.example",
        pubkey=key.public_key().public_bytes_raw(),
        accumulator=ACCUMULATOR_NATIVE_MMR,
    )
    other = Ed25519PrivateKey.generate()
    legacy = _stmt(
        other, _first(), iss="https://p.example/logs/1", sub="https://p.example/logs/1"
    )
    status, body = _post_checkpoint(client, legacy)
    assert status == 400 and "enrolled submitter" in body["detail"], body


def test_a_sub_log_key_that_is_itself_enrolled_is_refused(client, key):  # noqa: F811
    other = Ed25519PrivateKey.generate()
    configure_submitters(
        SubmitterAllowlist.from_list(
            [
                {
                    "log_id": "https://p.example",
                    "pubkey_hex": key.public_key().public_bytes_raw().hex(),
                    "accumulator": ACCUMULATOR_NATIVE_MMR,
                },
                {
                    "log_id": "https://p.example/logs/1",
                    "pubkey_hex": other.public_key().public_bytes_raw().hex(),
                    "accumulator": ACCUMULATOR_NATIVE_MMR,
                },
            ]
        )
    )
    status, body = _post_checkpoint(client, _stmt(key, _first(), sub="https://p.example/logs/1"))
    assert status == 400 and "enrolled submitter" in body["detail"], body


def test_a_sub_log_is_read_under_the_key_it_is_bound_to(client, key):  # noqa: F811
    from .signed_read import signed_read_headers

    log = "https://p.example/logs/1"
    _enroll(
        client,
        log_id="https://p.example",
        pubkey=key.public_key().public_bytes_raw(),
        accumulator=ACCUMULATOR_NATIVE_MMR,
    )
    assert _post_checkpoint(client, _stmt(key, _first(), sub=log))[0] == 200
    full = client.get(f"/checkpoints/{log}", headers=signed_read_headers(key, log))
    assert full.status_code == 200 and "root" in full.json()
    assert "root" not in client.get(f"/checkpoints/{log}").json()
    other = Ed25519PrivateKey.generate()
    assert client.get(f"/checkpoints/{log}", headers=signed_read_headers(other, log)).status_code == 403


# --- peak counts (capsule-anchor#171) -------------------------------------------


@pytest.mark.parametrize("size", [1, 3, 4, 10, 11, 38, 39])
def test_a_commitment_with_the_peak_count_of_its_size_is_accepted(key, size):  # noqa: F811
    parse_and_verify_checkpoint_cose(_stmt(key, _first(size)))


@pytest.mark.parametrize("size,peaks", [(4, 1), (4, 3), (10, 1), (11, 2), (1, 2)])
def test_a_commitment_with_another_peak_count_is_refused(key, size, peaks):  # noqa: F811
    claims = _first(size, commitment=b"".join(_node(f"w-{i}") for i in range(peaks)))
    with pytest.raises(NotACheckpointError, match="peaks"):
        parse_and_verify_checkpoint_cose(_stmt(key, claims))


def test_the_single_peak_fold_of_the_right_peaks_is_refused(key):  # noqa: F811
    """The case of #171: a single peak holding the fold of the peaks of a size
    that has two, which the service's folded-root comparison would not tell apart."""
    import capsule_anchor.anchoring.checkpoint_cose as cc

    peaks = [_node("c-0"), _node("c-1")]
    folded = cc._root_from_peaks(peaks)
    for commitment in (folded, cbor2.dumps([folded], canonical=True)):
        with pytest.raises(NotACheckpointError, match="peaks"):
            parse_and_verify_checkpoint_cose(_stmt(key, _first(4, commitment=commitment)))


def test_the_cbor_array_form_is_held_to_the_peak_count_too(key):  # noqa: F811
    good = _first(10, commitment=cbor2.dumps([_node("a"), _node("b")], canonical=True))
    parse_and_verify_checkpoint_cose(_stmt(key, good, sub="https://p.example"))
    bad = _first(10, commitment=cbor2.dumps([_node("a")], canonical=True))
    with pytest.raises(NotACheckpointError, match="has 1 peaks; a log of size 10 has 2"):
        parse_and_verify_checkpoint_cose(_stmt(key, bad, sub="https://p.example"))


@pytest.mark.parametrize("size", [2, 5, 6, 9, 100])
def test_a_size_that_is_not_a_complete_mmr_size_is_refused(key, size):  # noqa: F811
    with pytest.raises(NotACheckpointError, match="not a valid MMR size"):
        parse_and_verify_checkpoint_cose(_stmt(key, _first(size)))


def test_the_peak_count_of_prev_commitment_is_checked_against_prev_size(key):  # noqa: F811
    cp2 = cbor2.loads(cbor2.loads(_cose("cp2")).value[2])
    # cp2 of the vectors: log_size 11, prev_size 4; its prev_commitment has the two peaks of 4.
    assert len(cp2["prev_commitment"]) == 64
    for bad in (b"", cp2["prev_commitment"][:32], cp2["prev_commitment"] + _node("x")):
        claims = {**cp2, "prev_commitment": bad}
        with pytest.raises(NotACheckpointError):
            parse_and_verify_checkpoint_cose(_stmt(key, claims))
    # A first checkpoint (prev_size 0) has an empty prev_commitment.
    with pytest.raises(NotACheckpointError, match="peaks"):
        parse_and_verify_checkpoint_cose(_stmt(key, _first(prev_commitment=_node("x"))))


def test_a_foreign_accumulator_is_not_held_to_a_peak_count(client, key):  # noqa: F811
    _enroll(client, log_id="https://foreign.example", pubkey=key.public_key().public_bytes_raw())
    odd = _first(10, commitment=cbor2.dumps([_node("one-peak-for-a-size-with-two")], canonical=True))
    status, body = _post_checkpoint(
        client, _stmt(key, odd, iss="https://foreign.example", sub="https://foreign.example")
    )
    assert status == 200, body


# --- the -04 checks of the proof (6 to 8) ---------------------------------------


def _vector_claims(name: str) -> dict:
    return cbor2.loads(cbor2.loads(_cose(name)).value[2])


def _resign(key_: Ed25519PrivateKey, claims: dict) -> bytes:
    return _stmt(key_, claims, iss="https://producer.example", sub="https://producer.example/logs/1")


@pytest.fixture()
def producer() -> Ed25519PrivateKey:
    """The vectors' producer key (seed 0x07 repeated), so a vector's claims can be
    signed again with one change."""
    return Ed25519PrivateKey.from_private_bytes(bytes([7]) * 32)


def test_the_vectors_producer_key_signs_the_vectors_statements(producer):
    got = parse_and_verify_checkpoint_cose(_resign(producer, _vector_claims("cp2")))
    assert got["draft04"] is True and got["key_id"] == _VECTORS["conventions"]["producer_key"]


def test_a_growth_checkpoint_must_carry_its_proof(producer):
    claims = {k: v for k, v in _vector_claims("cp2").items() if k != "consistency_proof"}
    with pytest.raises(NotACheckpointError, match="must carry a consistency_proof"):
        parse_and_verify_checkpoint_cose(_resign(producer, claims))


@pytest.mark.parametrize("name", ["cp1", "cp3"])
def test_no_proof_when_the_log_is_new_or_did_not_grow(producer, name):
    claims = {**_vector_claims(name), "consistency_proof": cbor2.dumps([0, 0, [], []])}
    with pytest.raises(NotACheckpointError, match="consistency_proof"):
        parse_and_verify_checkpoint_cose(_resign(producer, claims))


def test_the_proof_must_be_a_byte_string_in_the_new_form(producer):
    proof = cbor2.loads(_vector_claims("cp2")["consistency_proof"])
    claims = {**_vector_claims("cp2"), "consistency_proof": proof}
    with pytest.raises(NotACheckpointError, match="byte string"):
        parse_and_verify_checkpoint_cose(_resign(producer, claims))


def _proof(name: str) -> list:
    return cbor2.loads(_vector_claims(name)["consistency_proof"])


@pytest.mark.parametrize(
    "mutate,match",
    [
        (lambda p: [5, p[1], p[2], p[3]], "does not span"),
        (lambda p: [p[0], 12, p[2], p[3]], "does not span"),
        (lambda p: [p[0], p[1], [[b"\x00" * 31]] + p[2][1:], p[3]], "consistency_proof is not"),
        (lambda p: [p[0], p[1], p[2], []], "does not take"),  # an empty right-peaks
        (lambda p: [p[0], p[1], p[2], [_node("x")] + p[3][1:]], "does not take"),  # a wrong suffix
        (lambda p: [p[0], p[1], [[_node("x")]] + p[2][1:], p[3]], "does not take"),  # a wrong path
        (lambda p: [p[0], p[1], p[2][:1], p[3]], "does not take"),  # a missing path
        (lambda p: [p[0], p[1], p[2]], "consistency_proof is not"),
    ],
)
def test_a_proof_that_does_not_take_prev_commitment_to_commitment_is_refused(producer, mutate, match):
    claims = {**_vector_claims("cp2"), "consistency_proof": cbor2.dumps(mutate(_proof("cp2")))}
    with pytest.raises(NotACheckpointError, match=match):
        parse_and_verify_checkpoint_cose(_resign(producer, claims))


def test_a_proof_of_the_vectors_fails_on_a_fresh_service_over_http(client, producer):
    """``cp2-bad-proof`` of the counting cases is refused before any state exists."""
    case = next(c for c in _VECTORS["counting"] if c["id"] == "neg-checkpoint-fails-its-checks")
    # The checkpoint of that case fails its own checks: its Receipt is not counted.
    assert case["counted"] is False
    claims = {**_vector_claims("cp2"), "consistency_proof": cbor2.dumps([4, 11, [[5], []], []])}
    status, body = _post_checkpoint(client, _resign(producer, claims))
    assert status == 400, body


def test_a_first_checkpoint_of_a_known_log_is_not_let_through_by_the_proof_policy(client, producer):
    """``cp1-resigned`` has no proof and prev_size 0: under the default ``warn``
    policy a proof-less checkpoint of the older form is only registered, but a -04
    checkpoint must extend the state, so it is refused once the log has moved."""
    for name in ("cp1", "cp2"):
        assert _post_checkpoint(client, _cose(name))[0] == 200
    status, body = _post_checkpoint(client, _cose("cp1-resigned"))
    assert status == 409, body
    assert body["detail"]["last_accepted_mmr_size"] == 11


def test_the_commitment_of_the_state_is_compared_not_a_fold_of_other_peaks(client):
    """The vectors' ``cp4-fork``: ``cp4``'s sizes over another history."""
    for name in ("cp1", "cp2"):
        assert _post_checkpoint(client, _cose(name))[0] == 200
    status, body = _post_checkpoint(client, _cose("cp4-fork"))
    assert status == 409, body
    assert base64.b64decode  # the refusal carries no Receipt
    assert "receipt_b64" not in body


def test_a_checkpoint_in_the_new_form_has_both_commitments_as_concatenated_peaks(producer):
    """Folds do not tell an encoding from another, so the service would sign status 1
    over a ``prev_commitment`` whose bytes are not the state's; the form is all or nothing."""
    claims = _vector_claims("cp2")
    peaks = [claims["prev_commitment"][i : i + 32] for i in range(0, 64, 32)]
    as_array = {**claims, "prev_commitment": cbor2.dumps(peaks, canonical=True)}
    with pytest.raises(NotACheckpointError, match="concatenated"):
        parse_and_verify_checkpoint_cose(_resign(producer, as_array))
    commitment = [claims["commitment"][i : i + 32] for i in range(0, 96, 32)]
    as_array = {**claims, "commitment": cbor2.dumps(commitment, canonical=True)}
    with pytest.raises(NotACheckpointError, match="concatenated"):
        parse_and_verify_checkpoint_cose(_resign(producer, as_array))


def test_the_older_form_with_a_cbor_array_proof_still_registers_without_one(client, key):  # noqa: F811
    """A checkpoint wholly in the older form is held to the proof policy, not to check 8."""
    peaks_a = [_node("o-0")]
    first = _stmt(
        key,
        {**_first(1), "commitment": cbor2.dumps(peaks_a, canonical=True)},
        sub="https://old.example",
        iss="https://old.example",
        content_type=_CLL_CONTENT_TYPE,
    )
    assert _post_checkpoint(client, first)[0] == 200
    grown = {
        **_first(3),
        "commitment": cbor2.dumps([_node("o-1")], canonical=True),
        "prev_size": 1,
        "prev_commitment": cbor2.dumps(peaks_a, canonical=True),
        "issued_at": "2026-10-13T01:00:00Z",
    }
    status, body = _post_checkpoint(
        client,
        _stmt(key, grown, sub="https://old.example", iss="https://old.example", content_type=_CLL_CONTENT_TYPE),
    )
    assert status == 200 and body["continuity_grade"] == "registered", body


def test_a_null_proof_is_not_an_absent_one(producer):
    claims = {**_vector_claims("cp1"), "consistency_proof": None}
    with pytest.raises(NotACheckpointError, match="null"):
        parse_and_verify_checkpoint_cose(_resign(producer, claims))


@pytest.mark.parametrize("prev", ["missing", None, cbor2.dumps([]), b"\x00"])
def test_the_first_checkpoint_of_a_log_has_a_zero_length_prev_commitment_byte_string(prev):
    key_ = Ed25519PrivateKey.generate()
    claims = _first()
    if prev == "missing":
        del claims["prev_commitment"]
    else:
        claims["prev_commitment"] = prev
    with pytest.raises(NotACheckpointError):
        parse_and_verify_checkpoint_cose(_stmt(key_, claims))


def test_leaf_count_is_checked_when_present(producer):
    claims = _vector_claims("cp2")
    assert claims["leaf_count"] == 7
    parse_and_verify_checkpoint_cose(_resign(producer, claims))
    for bad in (6, 8, True, "7"):
        with pytest.raises(NotACheckpointError, match="leaf_count"):
            parse_and_verify_checkpoint_cose(_resign(producer, {**claims, "leaf_count": bad}))


def test_a_proof_followed_by_more_cbor_is_refused(producer):
    claims = _vector_claims("cp2")
    padded = {**claims, "consistency_proof": claims["consistency_proof"] + cbor2.dumps(0)}
    with pytest.raises(NotACheckpointError, match="not valid CBOR"):
        parse_and_verify_checkpoint_cose(_resign(producer, padded))


def test_a_foreign_accumulator_needs_a_commitment_all_the_same(client, key):  # noqa: F811
    _enroll(client, log_id="https://foreign.example", pubkey=key.public_key().public_bytes_raw())
    status, body = _post_checkpoint(
        client,
        _stmt(
            key,
            _first(10, commitment=b""),
            iss="https://foreign.example",
            sub="https://foreign.example",
        ),
    )
    assert status == 400 and "empty" in body["detail"], body


def test_a_log_registered_before_its_issuer_was_enrolled_keeps_its_own_key(client, key):  # noqa: F811
    """``p/logs/1`` is an unenrolled issuer's own log key (the legacy form); enrolling ``p``
    afterwards must not move its reads to ``p``'s pin."""
    from .signed_read import signed_read_headers

    log = "https://p.example/logs/1"
    owner = Ed25519PrivateKey.generate()
    first = _stmt(owner, _first(), iss=log, sub=log, content_type=_CLL_CONTENT_TYPE)
    assert _post_checkpoint(client, first)[0] == 200
    _enroll(
        client,
        log_id="https://p.example",
        pubkey=key.public_key().public_bytes_raw(),
        accumulator=ACCUMULATOR_NATIVE_MMR,
    )
    assert client.get(f"/checkpoints/{log}", headers=signed_read_headers(owner, log)).status_code == 200
    assert client.get(f"/checkpoints/{log}", headers=signed_read_headers(key, log)).status_code == 403


def test_a_float_leaf_count_and_a_null_prev_commitment_are_refused_not_a_500(producer):
    claims = _vector_claims("cp2")
    with pytest.raises(NotACheckpointError, match="leaf_count"):
        parse_and_verify_checkpoint_cose(_resign(producer, {**claims, "leaf_count": 7.0}))
    with pytest.raises(NotACheckpointError):
        parse_and_verify_checkpoint_cose(_resign(producer, {**claims, "prev_commitment": None}))


def test_a_sub_log_record_is_read_under_the_key_that_signed_it_after_a_pin_rotation(client, key):  # noqa: F811
    """A proof-less checkpoint under ``warn`` replaces the record and leaves the bound
    tip on the retired key, which must not read what its replacement signed."""
    from .signed_read import signed_read_headers

    log = "https://p.example/logs/1"
    new = Ed25519PrivateKey.generate()

    def enroll(k):
        _enroll(
            client,
            log_id="https://p.example",
            pubkey=k.public_key().public_bytes_raw(),
            accumulator=ACCUMULATOR_NATIVE_MMR,
        )

    peaks_a = [_node("r-0")]
    older = {**_first(1), "commitment": cbor2.dumps(peaks_a, canonical=True)}
    enroll(key)
    assert _post_checkpoint(client, _stmt(key, older, sub=log, content_type=_CLL_CONTENT_TYPE))[0] == 200
    enroll(new)
    grown = {
        **_first(3),
        "commitment": cbor2.dumps([_node("r-1")], canonical=True),
        "prev_size": 1,
        "prev_commitment": cbor2.dumps(peaks_a, canonical=True),
        "issued_at": "2026-10-13T01:00:00Z",
    }
    status, body = _post_checkpoint(client, _stmt(new, grown, sub=log, content_type=_CLL_CONTENT_TYPE))
    assert status == 200 and body["continuity_grade"] == "registered", body
    got = client.get(f"/checkpoints/{log}", headers=signed_read_headers(new, log))
    assert got.status_code == 200 and got.json()["mmr_size"] == 3
    assert client.get(f"/checkpoints/{log}", headers=signed_read_headers(key, log)).status_code == 403
