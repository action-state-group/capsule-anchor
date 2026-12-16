"""capsule-anchor#163: ML-DSA-65/-87 checkpoints on ``POST /checkpoints``.

The statements in ``vectors/mldsa-checkpoint-vectors.json`` come from the CLL
Go reference signer (``vectors/mldsa_checkpoints_gen.go``), not from this
repository's own encoder.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path

import cbor2
import pytest
from capsule_anchor.anchoring import checkpoint_cose, checkpoint_read, router
from capsule_anchor.anchoring.checkpoint_keys import KEY_HEADER, ml_dsa_thumbprint
from capsule_anchor.anchoring.checkpoint_read import CODE_KEY_MISMATCH
from capsule_anchor.anchoring.router import configure_submitters
from capsule_anchor.anchoring.service import AnchorerService
from capsule_anchor.anchoring.submitters import SubmitterAllowlist, SubmitterConfigError
from capsule_anchor.app import create_app
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from fastapi.testclient import TestClient
from scitt_cose.receipt import verify_receipt
from scitt_cose.statement import build_signed_statement

from .signed_read import signed_read_headers
from .test_checkpoints_and_register_witness_host import (
    _checkpoint_claims,
    _checkpoint_cose,
    _entry_hash,
    _expected_record,
    _peaks_for,
    _pem,
)

VECTORS = json.loads(
    (Path(__file__).parent / "vectors" / "mldsa-checkpoint-vectors.json").read_text()
)
_PRIVATE = {-49: mldsa.MLDSA65PrivateKey, -50: mldsa.MLDSA87PrivateKey}
_NAME = {-49: "ML-DSA-65", -50: "ML-DSA-87"}


@pytest.fixture(params=VECTORS, ids=lambda v: _NAME[v["alg"]])
def vector(request):
    return request.param


@pytest.fixture()
def client(monkeypatch):
    monkeypatch.setenv("CAPSULE_ANCHOR_REQUIRE_CONSISTENCY_PROOF", "enforce")
    # A budget of this module's own: its posts must not use up the process-wide
    # one that later test modules share.
    monkeypatch.setattr(
        router, "_POST_LIMITER", router._SlidingWindowLimiter(max_calls=1000, window_s=60.0)
    )
    return TestClient(create_app())


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _key_header(public_key_hex: str) -> dict[str, str]:
    return {KEY_HEADER: _b64url(bytes.fromhex(public_key_hex))}


def _post(client, statement: bytes, headers=None):
    resp = client.post("/checkpoints", content=statement, headers=headers or {})
    return resp.status_code, resp.json()


def _send(client, vector, name="first", headers=None):
    return _post(
        client,
        bytes.fromhex(vector[f"{name}_hex"]),
        _key_header(vector["public_key_hex"]) if headers is None else headers,
    )


def _signer(vector):
    return _PRIVATE[vector["alg"]].from_seed_bytes(bytes.fromhex(vector["seed_hex"]))


def _expected_hash(vector, statement_hex: str) -> str:
    """The entry hash of the signing body the statement itself claims."""
    claims = cbor2.loads(cbor2.loads(bytes.fromhex(statement_hex)).value[2])
    prev = claims["prev_commitment"]
    record = _expected_record(
        log_id=vector["log_id"],
        mmr_size=claims["log_size"],
        new_peaks=cbor2.loads(claims["commitment"]),
        prev_size=claims["prev_size"],
        prev_peaks=cbor2.loads(prev) if prev else None,
        key_id=vector["kid_hex"],
        issued_at=claims["issued_at"],
    )
    return _entry_hash(record)


def test_thumbprint_matches_the_go_signers_kid(vector):
    public = bytes.fromhex(vector["public_key_hex"])
    assert ml_dsa_thumbprint(vector["alg"], public).hex() == vector["kid_hex"]
    assert _signer(vector).public_key().public_bytes_raw() == public


def test_first_and_follow_on_get_bound_verifiable_receipts(client, vector):
    pubkey_hex = client.get("/anchor/authority-pubkey").json()["pubkey_hex"]
    witness_pem = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pubkey_hex)).public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    for name, grade in (("first", "first-seen"), ("follow_on", "continuity-witnessed")):
        status, body = _send(client, vector, name)
        assert status == 200, body
        assert body["continuity_grade"] == grade
        assert body["entry_hash"] == _expected_hash(vector, vector[f"{name}_hex"])
        result = verify_receipt(
            base64.b64decode(body["receipt_b64"]),
            leaf_entry_hex=body["entry_hash"],
            log_public_key_pem=witness_pem,
        )
        assert result.ok, result


def test_forked_follow_on_is_refused_and_leaves_the_tip(client, vector):
    assert _send(client, vector)[0] == 200
    status, body = _send(client, vector, "fork")
    assert status == 409, body
    assert _send(client, vector, "follow_on")[1]["continuity_grade"] == "continuity-witnessed"


def _tampered(statement_hex: str) -> bytes:
    data = bytearray.fromhex(statement_hex)
    data[-1] ^= 1
    return bytes(data)


def _other_key(vector) -> str:
    return _PRIVATE[vector["alg"]].generate().public_key().public_bytes_raw().hex()


def test_refusals_register_nothing(client, vector):
    first = bytes.fromhex(vector["first_hex"])
    key = _key_header(vector["public_key_hex"])
    good = key[KEY_HEADER]
    other_alg = VECTORS[0] if vector is VECTORS[1] else VECTORS[1]
    cases = [
        (400, first, {}),
        (401, first, _key_header(_other_key(vector))),  # kid is not its thumbprint
        (401, first, _key_header(other_alg["public_key_hex"])),  # key does not fit alg
        (401, _tampered(vector["first_hex"]), key),
        (400, first, {KEY_HEADER: good[:-4]}),
        (400, first, {KEY_HEADER: good[:-1] + "="}),
        (400, first, [(KEY_HEADER, good), (KEY_HEADER, good)]),
        (400, first, {KEY_HEADER: f"{good},{good}"}),
    ]
    for want, statement, headers in cases:
        status, body = _post(client, statement, headers)
        assert status == want, (want, body)
    assert client.get(f"/checkpoints/{vector['log_id']}").status_code == 404


def test_a_bound_log_refuses_any_other_key(client, vector):
    assert _send(client, vector)[0] == 200
    ed = Ed25519PrivateKey.generate()
    status, body = _post(client, _checkpoint_cose(ed, log_id=vector["log_id"], mmr_size=97))
    assert (status, body["detail"]["code"]) == (403, "log_key_mismatch")


def test_ed25519_statement_takes_no_key_header(client):
    statement = _checkpoint_cose(Ed25519PrivateKey.generate(), log_id="ed", mmr_size=1)
    status, _ = _post(client, statement, _key_header(VECTORS[0]["public_key_hex"]))
    assert status == 400


@pytest.mark.parametrize("kid_is_own", [True, False])
def test_alg_minus_19(client, kid_is_own):
    key = Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes_raw()
    statement = build_signed_statement(
        cbor2.dumps(
            _checkpoint_claims(mmr_size=1, new_peaks=_peaks_for("ed19"), prev_size=0), canonical=True
        ),
        alg="Ed25519",
        private_key_pem=_pem(key),
        issuer="ed19",
        subject="ed19",
        content_type="application/cll-checkpoint+cbor",
        kid=raw if kid_is_own else bytes(32),
    )
    _enroll(log_id="ed19", pubkey=raw)
    assert _post(client, statement)[0] == (200 if kid_is_own else 401)


def _enroll(*, log_id: str, pubkey: bytes, alg: str | None = None):
    entry = {"log_id": log_id, "pubkey_hex": pubkey.hex(), "accumulator": "native_mmr"}
    if alg is not None:
        entry["alg"] = alg
    configure_submitters(SubmitterAllowlist.from_list([entry]))


def test_enrolled_log_follows_only_its_pin(client, vector):
    public = bytes.fromhex(vector["public_key_hex"])
    _enroll(log_id=vector["log_id"], pubkey=public, alg=_NAME[vector["alg"]])
    assert _send(client, vector, headers=_key_header(_other_key(vector)))[0] == 401
    status, body = _send(client, vector, headers={})
    assert status == 200, body
    read = client.get(
        f"/checkpoints/{vector['log_id']}",
        headers=signed_read_headers(_signer(vector), vector["log_id"]),
    )
    assert read.status_code == 200 and read.json()["key_id"] == vector["kid_hex"], read.text


def test_enrolled_pin_of_another_key_or_algorithm_refuses(client, vector):
    _enroll(log_id=vector["log_id"], pubkey=bytes.fromhex(_other_key(vector)), alg=_NAME[vector["alg"]])
    assert _send(client, vector, headers={})[0] == 401
    _enroll(log_id=vector["log_id"], pubkey=bytes(32))
    assert _send(client, vector, headers={})[0] == 401


@pytest.mark.parametrize(
    "entry",
    [
        {"alg": "ML-DSA-44", "pubkey_hex": "00" * 1312},
        {"alg": "ML-DSA-65", "pubkey_hex": "00" * 32},
        {"pubkey_hex": "00" * 1952},
        {"alg": [], "pubkey_hex": "00" * 32},
        {"alg": "ML-DSA-65", "pubkey_hex": "00" * 1952, "wire_form": "json-ed25519"},
    ],
)
def test_bad_enrollment_config_fails_startup(entry):
    with pytest.raises(SubmitterConfigError):
        SubmitterAllowlist.from_list([{"log_id": "x", **entry}])


def test_signed_read_needs_the_key_and_its_signature(client, vector):
    log_id = vector["log_id"]
    assert _send(client, vector)[0] == 200
    key = _key_header(vector["public_key_hex"])
    signed = signed_read_headers(_signer(vector), log_id)
    read = client.get(f"/checkpoints/{log_id}", headers={**signed, **key})
    assert read.status_code == 200 and read.json()["key_id"] == vector["kid_hex"], read.text
    # The public key alone is not a read.
    assert set(client.get(f"/checkpoints/{log_id}", headers=key).json()) == {
        "log_id",
        "equivocations",
    }
    other = _PRIVATE[vector["alg"]].generate()
    for headers in (
        signed,  # no key sent: the witness holds only its thumbprint
        {**signed_read_headers(other, log_id), **key},
        {**signed_read_headers(other, log_id), **_key_header(_other_key(vector))},
        {**signed_read_headers(Ed25519PrivateKey.generate(), log_id), **key},
    ):
        refused = client.get(f"/checkpoints/{log_id}", headers=headers)
        assert refused.status_code == 403, refused.text
        assert refused.json()["detail"]["code"] == CODE_KEY_MISMATCH


def test_the_binding_survives_a_reopened_store(tmp_path, vector):
    from capsule_anchor.anchoring.checkpoint_cose import parse_and_verify_checkpoint_cose

    cp = parse_and_verify_checkpoint_cose(
        bytes.fromhex(vector["first_hex"]),
        submitted_key=bytes.fromhex(vector["public_key_hex"]),
    )
    path = str(tmp_path / "ct.db")
    AnchorerService(db_path=path).witness_checkpoint(cp)
    reopened = AnchorerService(db_path=path)
    assert reopened.checkpoint_owner_key(vector["log_id"]) == (vector["kid_hex"], vector["alg"])


def test_a_48_byte_kid_that_is_not_the_keys_sha384_thumbprint_is_refused(client):
    # CLL -05: the CNSA 2.0 kid is the SHA-384 thumbprint; a zero kid is not (the accepted
    # profile is in test_checkpoint_cnsa.py).
    key = mldsa.MLDSA87PrivateKey.generate()
    statement = build_signed_statement(
        b"",
        alg="ML-DSA-87",
        private_key_pem=key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()),
        issuer="cnsa",
        subject="cnsa",
        content_type="application/cll-checkpoint+cbor",
        kid=bytes(48),
    )
    status, body = _post(client, statement, _key_header(key.public_key().public_bytes_raw().hex()))
    assert (status, body["detail"]) == (401, "kid is not the thumbprint of the key")


def test_a_48_byte_kid_under_ml_dsa_65_is_not_called_cnsa2(client):
    key = mldsa.MLDSA65PrivateKey.generate()
    statement = build_signed_statement(
        b"",
        alg="ML-DSA-65",
        private_key_pem=key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()),
        issuer="k48",
        subject="k48",
        content_type="application/cll-checkpoint+cbor",
        kid=bytes(48),
    )
    status, body = _post(client, statement, _key_header(key.public_key().public_bytes_raw().hex()))
    assert status == 400 and "CNSA" not in body["detail"], body


def test_a_build_without_ml_dsa_answers_503(client, monkeypatch):
    def unsupported(alg, public_key):
        raise UnsupportedAlgorithm("ML-DSA")

    monkeypatch.setattr(checkpoint_cose, "ml_dsa_public_key", unsupported)
    assert _send(client, VECTORS[0])[0] == 503


def test_a_build_without_ml_dsa_refuses_a_read_like_any_other(client, monkeypatch):
    vector = VECTORS[0]
    assert _send(client, vector)[0] == 200

    def unsupported(alg, public_key):
        raise UnsupportedAlgorithm("ML-DSA")

    monkeypatch.setattr(checkpoint_read, "ml_dsa_public_key", unsupported)
    refused = client.get(
        f"/checkpoints/{vector['log_id']}",
        headers={
            **signed_read_headers(_signer(vector), vector["log_id"]),
            **_key_header(vector["public_key_hex"]),
        },
    )
    assert refused.status_code == 403, refused.text
    assert refused.json()["detail"]["code"] == CODE_KEY_MISMATCH
    assert refused.headers["cache-control"] == "no-store"
