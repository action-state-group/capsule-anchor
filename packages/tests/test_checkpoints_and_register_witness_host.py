# SPDX-License-Identifier: Apache-2.0
"""Tests for the witness-host canonical routes: POST /checkpoints (default) and
POST /register (explicit opt-in) -- both always reachable on the SAME service,
per the single-host witness ruling (2026-08-27, supersedes the earlier
WITNESS_ONLY separate-deployment plan from #29).

``/checkpoints`` is STAGE 1 of the CLL (Checkpointed Local Log,
draft-mih-scitt-checkpointed-local-log) checkpoint witness: a SEPARATE,
stricter surface from the ``mmr-checkpoint`` artifact_type recognition on
``/transparency/register-statement`` (see ``test_checkpoint_witness.py``).

Since the wire alignment (rider 1, 2026-08-27)
this surface accepts a COSE_Sign1 statement (RFC 8949 canonical CBOR claims,
content type ``application/cll-checkpoint+cbor``) -- NOT JSON. This file
builds those COSE statements from scratch with ``scitt_cose`` + ``cbor2`` +
``cryptography`` alone, deliberately never importing capsule-emit: the
witness (and these tests) must exercise verifying what a STRANGER's bytes
claim, independent of any capsule-emit-side opinion of them (same boundary
rule ``capsule_anchor.anchoring.checkpoint_cose`` itself follows).

This surface:
  * accepts a COSE-wire CLL checkpoint statement and refuses anything else
    with a named error (400) -- BEFORE any signature check;
  * independently verifies the checkpoint's own COSE_Sign1 signature
    server-side before ever counter-signing -- 401 on failure, never
    appended/counter-signed;
  * is CHECKPOINT-AWARE (stage 2):
    inclusion verified under the accepted witness key, the receipt signs the
    log root plus a signed `iat` + `grade`. A checkpoint WITHOUT a
    `consistency_proof` claim is still accepted unconditionally (graded
    `registered`, or `first-seen` for an unknown `log_id`) -- this file's own
    per-log_id-state tests below cover that. A checkpoint WITH a
    `consistency_proof` is additionally checked against this witness's own
    last-accepted state for that `log_id` and refused (409) on a mismatch --
    see ``test_checkpoint_continuity.py`` for that coverage; this file stays
    scoped to the proof-LESS default path plus signature/structural gates.

``/register`` is the explicit opt-in, plain-SCITT-interop digest-registration
route -- identical behavior to the legacy ``/v1/digest`` alias (see
``test_endpoint_consolidation.py`` for the legacy-route coverage), UNCHANGED
by the COSE-wire alignment (it never touches checkpoints at all). Privacy is
enforced at the ROUTE level here, not a host-level gate: both routes are
always reachable on this same service -- see ``test_no_host_level_gate``
below, and ``capsule_emit``'s no-egress CI test for the client-side half of
this guarantee.
"""
from __future__ import annotations

import base64
import hashlib
import json
import threading
import time

import cbor2
import pytest
from cll.checkpoint.core import peaks as mmr_peaks
from capsule_anchor.anchoring.service import _COSE_GRADE_LABEL, _CWT_IAT, build_cose_receipt
from capsule_anchor.app import create_app
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from fastapi.testclient import TestClient
from scitt_cose.statement import HDR_CWT_CLAIMS, build_signed_statement

from capsule_anchor.anchoring.service import CheckpointSignatureError, _checkpoint_digest

from .signed_read import signed_read_headers
from .test_checkpoint_continuity import _Log, _proof_claim

#: Must match capsule_anchor.anchoring.checkpoint_cose.CLL_CHECKPOINT_CONTENT_TYPE
#: (== capsule_emit.checkpoint.cose_wire.CLL_CHECKPOINT_CONTENT_TYPE) exactly.
_CLL_CONTENT_TYPE = "application/cll-checkpoint+cbor"
_WIRE_KIND = "cll-checkpoint"


def _root_from_peaks(peak_hashes: list[bytes]) -> bytes:
    """Same right-to-left pairwise fold as ``checkpoint_cose._root_from_peaks``
    / ``capsule_emit.checkpoint.core.root_from_peaks`` -- reimplemented here,
    independently, so this test file can predict the ``root``/``prev_root``
    the server itself derives from a submitted peak-list commitment."""
    if not peak_hashes:
        return bytes(32)
    hashes = list(peak_hashes)
    while len(hashes) > 1:
        right = hashes.pop()
        left = hashes.pop()
        hashes.append(hashlib.sha256(right + left).digest())
    return hashes[0]


def _commitment(peak_hashes: list[bytes]) -> bytes:
    """The MMRIVER-conformant commitment object: canonical CBOR ``[ *bstr ]``."""
    return cbor2.dumps(peak_hashes, canonical=True)


def _peaks_for(seed: str, n: int = 1) -> list[bytes]:
    """``n`` synthetic 32-byte peak hashes, deterministic from ``seed`` --
    these tests never run a real MMR, they only need SOME peak list whose
    fold (:func:`_root_from_peaks`) the server can independently reproduce."""
    return [hashlib.sha256(f"{seed}-{i}".encode()).digest() for i in range(n)]


def _peak_count(size: int) -> int:
    """The number of peaks a log of ``size`` nodes has: the count a native
    checkpoint's commitment must carry (capsule-anchor#171)."""
    return len(mmr_peaks(size))


def _padded(peaks: list[bytes], size: int) -> list[bytes]:
    """``peaks`` extended to the count a log of ``size`` nodes has. Most tests
    need SOME peak list and pass a single synthetic peak whatever the size;
    a native checkpoint's commitment must have the right count
    (capsule-anchor#171), so the helper pads it. A test of the count itself
    passes ``claims=`` and gets exactly what it wrote."""
    try:
        want = _peak_count(size)
    except Exception:  # noqa: BLE001 -- a foreign accumulator's size need not be an MMR size
        return list(peaks)
    if len(peaks) >= want:
        return list(peaks)
    return list(peaks) + _peaks_for(f"pad-{peaks[0].hex()[:8]}", want - len(peaks))


def _pem(key: Ed25519PrivateKey) -> bytes:
    return key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())


def _checkpoint_claims(
    *,
    mmr_size: int,
    new_peaks: list[bytes],
    prev_size: int = 0,
    prev_peaks: list[bytes] | None = None,
    issued_at: str = "2026-08-26T00:00:00Z",
    kind: str = _WIRE_KIND,
) -> dict:
    return {
        "kind": kind,
        "log_size": mmr_size,
        "commitment": _commitment(new_peaks),
        "prev_size": prev_size,
        "prev_commitment": _commitment(prev_peaks) if prev_peaks else b"",
        "issued_at": issued_at,
    }


def _checkpoint_cose(
    key: Ed25519PrivateKey,
    *,
    log_id: str,
    mmr_size: int,
    prev_size: int = 0,
    new_peaks: list[bytes] | None = None,
    prev_peaks: list[bytes] | None = None,
    issued_at: str = "2026-08-26T00:00:00Z",
    kid: bytes | None = None,
    content_type: str = _CLL_CONTENT_TYPE,
    subject: str | None = None,
    claims: dict | None = None,
) -> bytes:
    """Build a COSE_Sign1 CLL checkpoint statement from scratch, signed by
    ``key``. ``kid`` defaults to ``key``'s own raw public bytes (the honest
    case); pass a DIFFERENT 32 bytes to simulate a checkpoint whose claimed
    signer does not match who actually signed it. ``claims`` overrides the
    whole claims map (for malformed/adversarial payloads); otherwise built
    from the other kwargs via :func:`_checkpoint_claims`.
    """
    if new_peaks is None:
        new_peaks = _peaks_for(f"{log_id}-{mmr_size}")
    if claims is None:
        new_peaks = _padded(new_peaks, mmr_size)
        if prev_size > 0:
            prev_peaks = _padded(
                prev_peaks if prev_peaks is not None else _peaks_for(f"{log_id}-{prev_size}"),
                prev_size,
            )
        claims = _checkpoint_claims(
            mmr_size=mmr_size,
            new_peaks=new_peaks,
            prev_size=prev_size,
            prev_peaks=prev_peaks,
            issued_at=issued_at,
        )
    payload = cbor2.dumps(claims, canonical=True)
    if kid is None:
        kid = key.public_key().public_bytes_raw()
    if subject is None:
        subject = f"{log_id}#{mmr_size}"
    return build_signed_statement(
        payload,
        alg="EdDSA",
        private_key_pem=_pem(key),
        issuer=log_id,
        subject=subject,
        content_type=content_type,
        kid=kid,
    )


def _tamper_payload(cose_bytes: bytes, new_claims: dict) -> bytes:
    """Swap a COSE_Sign1 statement's payload for a DIFFERENT claims map
    while leaving its protected header and signature bytes untouched -- the
    signature no longer covers the new payload, so this always fails
    verification cleanly (unlike flipping a random byte, which risks
    corrupting the outer CBOR structure and getting a different, unrelated
    "malformed" error instead of a clean signature failure)."""
    outer = cbor2.loads(cose_bytes)
    protected, unprotected, _payload, signature = outer.value
    new_payload = cbor2.dumps(new_claims, canonical=True)
    return cbor2.dumps(cbor2.CBORTag(outer.tag, [protected, unprotected, new_payload, signature]))


def _expected_record(
    *,
    log_id: str,
    mmr_size: int,
    new_peaks: list[bytes],
    prev_size: int = 0,
    prev_peaks: list[bytes] | None = None,
    issued_at: str = "2026-08-26T00:00:00Z",
    key_id: str,
) -> dict:
    """The 9-field ``CheckpointRecord``-shaped dict the server reconstructs
    from a COSE statement built with the same parameters -- what
    ``AnchorerService.witness_checkpoint``'s digest/idempotency scheme is
    computed over. MUST match ``checkpoint_cose.parse_and_verify_checkpoint_cose``'s
    own reconstruction exactly."""
    return {
        "v": 1,
        "kind": "mmr_checkpoint",
        "log_id": log_id,
        "mmr_size": mmr_size,
        "root": _root_from_peaks(new_peaks).hex(),
        "prev_size": prev_size,
        "prev_root": _root_from_peaks(prev_peaks).hex() if prev_peaks else "",
        "key_id": key_id,
        "timestamp": issued_at,
    }


def _signing_body(cp: dict) -> bytes:
    fields = (
        "v", "kind", "log_id", "mmr_size", "root", "prev_size", "prev_root", "key_id", "timestamp",
    )
    body = {k: cp[k] for k in fields}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def _digest(cp: dict) -> str:
    return hashlib.sha256(_signing_body(cp)).hexdigest()


def _entry_hash(cp: dict) -> str:
    return hashlib.sha256(bytes.fromhex(_digest(cp))).hexdigest()


@pytest.fixture()
def key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


@pytest.fixture()
def client():
    return TestClient(create_app())


def _post_checkpoint(client: TestClient, cose_bytes: bytes) -> tuple[int, dict]:
    resp = client.post(
        "/checkpoints", content=cose_bytes, headers={"Content-Type": _CLL_CONTENT_TYPE}
    )
    return resp.status_code, (resp.json() if resp.content else {})


def _receipt_protected_header(receipt_b64: str) -> dict:
    """Decode a base64 COSE Receipt and return its PROTECTED header map --
    the signed-time-and-grade tests use this to prove
    ``iat``/``grade`` are inside the SIGNED bytes, not just the response body."""
    receipt = base64.b64decode(receipt_b64)
    protected_bstr = cbor2.loads(receipt).value[0]
    return dict(cbor2.loads(protected_bstr))


# --- accepted path -----------------------------------------------------------


def test_checkpoint_accepted_returns_stamp(client, key):
    new_peaks = _peaks_for("log-A-100", _peak_count(98))
    cose = _checkpoint_cose(key, log_id="log-A", mmr_size=98, new_peaks=new_peaks)
    expected = _expected_record(
        log_id="log-A", mmr_size=98, new_peaks=new_peaks, key_id=key.public_key().public_bytes_raw().hex()
    )
    status, body = _post_checkpoint(client, cose)
    assert status == 200, body
    assert body["entry_hash"] == _entry_hash(expected)
    assert body["entry_hash_scheme"] == "legacy"
    assert body["leaf_index"] == 0
    assert body["tree_size"] == 1
    assert body["receipt_b64"]


def test_checkpoint_receipt_signs_witness_iat(client, key):
    """The receipt's PROTECTED
    header now carries the witness's own registration clock (`iat`, CWT
    claims label 15 -> claim 6), so it is covered by the signature -- not
    just present in the unsigned response body."""
    before = int(time.time())
    new_peaks = _peaks_for("log-iat-1")
    cose = _checkpoint_cose(key, log_id="log-iat", mmr_size=1, new_peaks=new_peaks)
    status, body = _post_checkpoint(client, cose)
    after = int(time.time())
    assert status == 200, body
    protected = _receipt_protected_header(body["receipt_b64"])
    claims = protected[HDR_CWT_CLAIMS]
    iat = claims[_CWT_IAT]
    assert before <= iat <= after
    # Non-enrolled log_id: no grade to sign.
    assert _COSE_GRADE_LABEL not in protected


def test_enrolled_checkpoint_receipt_signs_grade(client, agentrust_key):
    """An ENROLLED submission's `grade` (unsigned before this fix -- see
    ``test_grade_is_not_part_of_the_signing_body_or_digest`` for the digest
    side of that same finding) now also rides in the SIGNED protected
    header, matching the response body's `grade` field exactly."""
    _enroll(client, log_id=_TRACE_REGISTRY_LOG_ID, pubkey=agentrust_key.public_key().public_bytes_raw())
    new_peaks = _peaks_for("log-grade-1")
    cose = _checkpoint_cose(agentrust_key, log_id=_TRACE_REGISTRY_LOG_ID, mmr_size=1, new_peaks=new_peaks)
    status, body = _post_checkpoint(client, cose)
    assert status == 200, body
    assert body["grade"] == GRADE_OBSERVED_ONLY
    protected = _receipt_protected_header(body["receipt_b64"])
    assert protected[_COSE_GRADE_LABEL] == body["grade"]
    assert HDR_CWT_CLAIMS in protected  # iat still signed too


def test_receipt_protected_header_carries_the_authority_kid(client, key, agentrust_key):
    """A COSE Receipt names the key that signed it (capsule-anchor#103).

    RFC 9943 Section 6 makes ``kid`` (4) MUST on a Receipt that carries
    neither ``x5t`` nor ``x5chain``, so ``build_cose_receipt`` signs the
    authority key's ``key_id`` (the value ``/health``,
    ``/anchor/authority-pubkey`` and the DID document publish) into the
    protected header. Both the enrolled (grade-bearing) and non-enrolled
    shapes are checked. Receipts issued before #103 carry no ``kid``, so a
    verifier still resolves their key from the published keys.
    """
    cose_label_kid = 4
    key_id = client.get("/health").json()["key_id"].encode("utf-8")

    status, body = _post_checkpoint(
        client, _checkpoint_cose(key, log_id="log-kid", mmr_size=1,
                                 new_peaks=_peaks_for("log-kid-1")))
    assert status == 200, body
    assert _receipt_protected_header(body["receipt_b64"])[cose_label_kid] == key_id

    _enroll(client, log_id=_TRACE_REGISTRY_LOG_ID,
            pubkey=agentrust_key.public_key().public_bytes_raw())
    status, body = _post_checkpoint(
        client, _checkpoint_cose(agentrust_key, log_id=_TRACE_REGISTRY_LOG_ID,
                                 mmr_size=1, new_peaks=_peaks_for("log-kid-2")))
    assert status == 200, body
    enrolled = _receipt_protected_header(body["receipt_b64"])
    assert enrolled[_COSE_GRADE_LABEL] == body["grade"]
    assert enrolled[cose_label_kid] == key_id


def test_resubmitting_the_same_checkpoint_is_idempotent(client, key):
    cose = _checkpoint_cose(key, log_id="log-B", mmr_size=50, new_peaks=_peaks_for("log-B-50"))
    s1, b1 = _post_checkpoint(client, cose)
    s2, b2 = _post_checkpoint(client, cose)
    assert s1 == s2 == 200
    assert b1["entry_hash"] == b2["entry_hash"]
    assert b1["leaf_index"] == b2["leaf_index"]


# --- checkpoint-only gate: reject non-checkpoint / malformed artifacts -------


def test_non_checkpoint_content_type_refused_with_named_error(client, key):
    """A well-formed, well-signed COSE_Sign1 statement for a DIFFERENT
    purpose (wrong content type) is not a CLL checkpoint -- refused by name,
    never signature-checked as if it were one."""
    claims = {"unrelated": "payload"}
    payload = cbor2.dumps(claims, canonical=True)
    cose = build_signed_statement(
        payload,
        alg="EdDSA",
        private_key_pem=_pem(key),
        issuer="log-X",
        subject="log-X#1",
        content_type="application/some-other-statement+cbor",
        kid=key.public_key().public_bytes_raw(),
    )
    status, body = _post_checkpoint(client, cose)
    assert status == 400
    assert "checkpoint" in body["detail"].lower()


def test_garbage_bytes_refused_400_not_500(client):
    """Bytes that aren't even valid COSE/CBOR at all -- the checkpoint-only
    gate's most basic case -- never a 500."""
    status, body = _post_checkpoint(client, b"not-cose-at-all")
    assert status == 400
    assert "malformed" in body["detail"].lower() or "cose" in body["detail"].lower()


def test_missing_commitment_claim_refused_400(client, key):
    claims = _checkpoint_claims(mmr_size=10, new_peaks=_peaks_for("log-C-10"))
    del claims["commitment"]
    cose = _checkpoint_cose(key, log_id="log-C", mmr_size=10, claims=claims)
    status, body = _post_checkpoint(client, cose)
    assert status == 400
    assert "commitment" in body["detail"].lower()


def test_wrong_kind_refused_400(client, key):
    cose = _checkpoint_cose(
        key, log_id="log-D", mmr_size=10, new_peaks=_peaks_for("log-D-10"),
        claims=_checkpoint_claims(mmr_size=10, new_peaks=_peaks_for("log-D-10"), kind="offer_terms"),
    )
    status, body = _post_checkpoint(client, cose)
    assert status == 400
    assert "kind" in body["detail"].lower()


def test_malformed_commitment_refused_400(client, key):
    claims = _checkpoint_claims(mmr_size=10, new_peaks=_peaks_for("log-E-10"))
    claims["commitment"] = cbor2.dumps([b"too-short"], canonical=True)  # not 32-byte peaks
    cose = _checkpoint_cose(key, log_id="log-E", mmr_size=10, claims=claims)
    status, body = _post_checkpoint(client, cose)
    assert status == 400


def test_prev_size_not_less_than_mmr_size_refused_400(client, key):
    claims = _checkpoint_claims(
        mmr_size=10,
        new_peaks=_peaks_for("log-F-10", 2),
        prev_size=10,
        prev_peaks=_peaks_for("log-F-prev", 2),
    )
    cose = _checkpoint_cose(key, log_id="log-F", mmr_size=10, claims=claims)
    status, body = _post_checkpoint(client, cose)
    assert status == 400
    # Not the peak count: a log that did not grow must repeat its commitment.
    assert "must repeat its prev_commitment" in body["detail"]


# --- signature verification ---------------------------------------------------


def test_invalid_signature_refused_401_and_never_countersigned(client, key):
    cose = _checkpoint_cose(key, log_id="log-G", mmr_size=98, new_peaks=_peaks_for("log-G-100"))
    tampered = _tamper_payload(
        cose, _checkpoint_claims(mmr_size=999, new_peaks=_peaks_for("log-G-999"))  # tamper after signing
    )
    sth_before = client.get("/anchor/sth")
    status, body = _post_checkpoint(client, tampered)
    assert status == 401, body
    assert "signature" in body["detail"].lower()
    # nothing appended: STH still empty (log was untouched by the refusal)
    sth_after = client.get("/anchor/sth")
    assert sth_before.status_code == sth_after.status_code == 503


def test_signature_by_wrong_key_refused_401(client, key):
    other_key = Ed25519PrivateKey.generate()
    # signed by `key`, but the envelope CLAIMS `other_key`'s public bytes as its kid
    cose = _checkpoint_cose(
        key, log_id="log-H", mmr_size=10, new_peaks=_peaks_for("log-H-10"),
        kid=other_key.public_key().public_bytes_raw(),
    )
    status, body = _post_checkpoint(client, cose)
    assert status == 401, body


def test_missing_kid_refused_400_not_500(client, key):
    """No/short kid is a STRUCTURAL problem the checkpoint-only gate catches
    BEFORE any signature check is even attempted (there is no key to check
    against) -- 400, not 401; still never a 500."""
    cose = _checkpoint_cose(
        key, log_id="log-I", mmr_size=10, new_peaks=_peaks_for("log-I-10"), kid=b"too-short"
    )
    status, body = _post_checkpoint(client, cose)
    assert status == 400, body


# --- proof-less submissions: never refused for lack of a consistency_proof --


@pytest.mark.usefixtures("warn_policy")
def test_stateless_no_rollback_check_across_same_log_id(client, key):
    """A checkpoint that carries NO `consistency_proof` is never refused for
    a rollback/fork shape against a prior one for the SAME log_id -- the
    stage-2 continuity gate (test_checkpoint_continuity.py) only ever runs
    when a proof is attached; absent proof always grades `registered` (or
    `first-seen`), by design, so a pre-stage-2 client keeps working
    unmodified. This is NOT "no per-log_id state exists" (it does -- see
    checkpoint_witnesses); it is "the state is never consulted to REFUSE a
    proof-less write"."""
    cose1 = _checkpoint_cose(key, log_id="log-J", mmr_size=98, new_peaks=_peaks_for("log-J-100"))
    s1, b1 = _post_checkpoint(client, cose1)
    assert s1 == 200, b1

    # A "rollback" shape (mmr_size smaller than the previous submission for
    # the same log_id) — would 409 on the stateful surface, but this route
    # never consults or stores per-log_id state.
    cose2 = _checkpoint_cose(
        key, log_id="log-J", mmr_size=50, new_peaks=_peaks_for("log-J-50"), issued_at="2026-08-26T00:05:00Z"
    )
    s2, b2 = _post_checkpoint(client, cose2)
    assert s2 == 200, b2
    assert b2["leaf_index"] != b1["leaf_index"]


@pytest.mark.usefixtures("warn_policy")
def test_two_valid_checkpoints_get_distinct_leaves(client, key):
    peaks_10 = _peaks_for("log-K-10")
    cose1 = _checkpoint_cose(key, log_id="log-K", mmr_size=10, new_peaks=peaks_10)
    cose2 = _checkpoint_cose(
        key, log_id="log-K", mmr_size=19, new_peaks=_peaks_for("log-K-20"),
        prev_size=10, prev_peaks=peaks_10, issued_at="2026-08-26T00:10:00Z",
    )
    s1, b1 = _post_checkpoint(client, cose1)
    s2, b2 = _post_checkpoint(client, cose2)
    assert s1 == s2 == 200
    assert b1["entry_hash"] != b2["entry_hash"]
    assert b1["leaf_index"] != b2["leaf_index"]


# --- /register: explicit opt-in digest registration ---------------------------


def test_register_returns_full_scitt_receipt(client):
    cid = "c" * 64
    resp = client.post("/register", json={"capsule_id": cid})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["entry_hash"] == hashlib.sha256(bytes.fromhex(cid)).hexdigest()
    assert body["entry_hash_scheme"] == "legacy"


def test_register_receipt_signs_iat_but_never_a_grade(client):
    """A plain digest registration (no checkpoint, no enrollment) still gets
    its own registration time signed into the receipt -- but never a
    `grade`, since this surface has none to give (see the checkpoint-side
    ``test_checkpoint_receipt_signs_witness_iat`` for the twin assertion)."""
    before = int(time.time())
    cid = "e" * 64
    resp = client.post("/register", json={"capsule_id": cid})
    after = int(time.time())
    assert resp.status_code == 200, resp.text
    body = resp.json()
    protected = _receipt_protected_header(body["receipt_b64"])
    assert before <= protected[HDR_CWT_CLAIMS][_CWT_IAT] <= after
    assert _COSE_GRADE_LABEL not in protected
    assert body["receipt_b64"]


def test_register_is_byte_identical_to_legacy_v1_digest(client):
    """/register is the canonical name; /v1/digest is the legacy alias kept for
    existing anchor.aac callers -- same handler, so a given capsule_id produces
    the identical receipt shape through either route."""
    cid = "d" * 64
    via_register = client.post("/register", json={"capsule_id": cid})
    via_legacy = client.post("/v1/digest", json={"capsule_id": cid})
    assert via_register.status_code == via_legacy.status_code == 200
    assert via_register.json() == via_legacy.json()


def test_register_never_accepts_a_checkpoint_cose_body_as_a_digest(client, key):
    """/register treats its body as a JSON ``{"capsule_id": ...}`` request --
    posting raw COSE checkpoint bytes to it is just a validation error (it
    isn't even JSON), not a channel that bypasses /checkpoints' signature
    verification."""
    cose = _checkpoint_cose(key, log_id="log-L", mmr_size=10, new_peaks=_peaks_for("log-L-10"))
    resp = client.post(
        "/register", content=cose, headers={"Content-Type": "application/json"}
    )
    # COSE/CBOR bytes are not valid JSON at all -- FastAPI's own body parser
    # rejects it (400) before pydantic's DigestRequest model is ever reached.
    assert resp.status_code == 400, resp.text


# --- two-route model: privacy is route-level, not a host-level gate -----------


def test_both_routes_always_reachable_on_the_same_service(client, key, monkeypatch):
    """The witness-host ruling (2026-08-27) replaces the earlier WITNESS_ONLY
    host-level reject (#29) with route-level privacy: /checkpoints (default)
    and /register (opt-in) are BOTH always reachable on one deployment -- there
    is no env flag that hides either. Setting the old WITNESS_ONLY var is a
    no-op now (it named no code path after the supersession)."""
    monkeypatch.setenv("WITNESS_ONLY", "1")
    client = TestClient(create_app())

    cose = _checkpoint_cose(key, log_id="log-M", mmr_size=10, new_peaks=_peaks_for("log-M-10"))
    checkpoint_resp = client.post(
        "/checkpoints", content=cose, headers={"Content-Type": _CLL_CONTENT_TYPE}
    )
    assert checkpoint_resp.status_code == 200, checkpoint_resp.text

    register_resp = client.post("/register", json={"capsule_id": "e" * 64})
    assert register_resp.status_code == 200, register_resp.text

    legacy_digest_resp = client.post("/v1/digest", json={"capsule_id": "f" * 64})
    assert legacy_digest_resp.status_code == 200, legacy_digest_resp.text


def test_legacy_v1_checkpoint_route_no_longer_exists(client, key):
    """/v1/checkpoint (PR #29's original path, never documented, never called
    by any client -- see repo-wide grep) is renamed to /checkpoints outright;
    no dual-mount, no deprecation period, since nothing depended on the old
    path."""
    cose = _checkpoint_cose(key, log_id="log-N", mmr_size=10, new_peaks=_peaks_for("log-N-10"))
    resp = client.post(
        "/v1/checkpoint", content=cose, headers={"Content-Type": _CLL_CONTENT_TYPE}
    )
    assert resp.status_code == 404


# --- enrolled submitter allowlist (submitters.py) -----------------------------
#
# /checkpoints was fully open (any
# self-asserted `kid` is trusted, for any `log_id`) before this allowlist
# existed -- see every test above, none of which enroll a log_id and all of
# which keep passing unmodified (proving non-enrolled log_ids stay open).
# These tests cover the NEW, additive behavior: for a log_id present in the
# config-driven allowlist, verification uses the PINNED key from config, and
# the self-asserted `kid` is ignored entirely.

from capsule_anchor.anchoring.router import (  # noqa: E402
    _SlidingWindowLimiter,
    configure_submitters,
)
from capsule_anchor.anchoring.submitters import (  # noqa: E402
    ACCUMULATOR_FOREIGN,
    ACCUMULATOR_NATIVE_MMR,
    DEFAULT_CONFIG_PATH,
    GRADE_OBSERVED_ONLY,
    GRADE_MMR_VERIFIED,
    WIRE_FORM_COSE_SIGN1,
    WIRE_FORM_JSON_ED25519,
    SubmitterAllowlist,
)

_TRACE_REGISTRY_LOG_ID = "trace-registry/v1"
_TRACE_REGISTRY_PUBKEY_HEX = (
    "bc133259c094f63694b4ec48a295d7501a9a0cd536df5631fb4663c155f7bc90"
)


@pytest.fixture()
def agentrust_key() -> Ed25519PrivateKey:
    """A LOCALLY GENERATED test key standing in for AgenTrust's real private
    key (which this repo never holds) -- used to build "honest" enrolled
    submissions. Tests that need to prove the PINNED key (not this one) is
    what's actually checked configure the allowlist with a DIFFERENT pubkey
    than this key's own."""
    return Ed25519PrivateKey.generate()


def _enroll(
    client: TestClient,
    *,
    log_id: str,
    pubkey: bytes,
    accumulator: str = ACCUMULATOR_FOREIGN,
    rate_limit_per_min: int = 60,
    wire_form: str = WIRE_FORM_COSE_SIGN1,
) -> None:
    """Configure the shared allowlist with exactly one entry. Safe to call
    after ``client`` was built -- ``configure_submitters`` is process-wide
    module state, same pattern as ``configure_service``, and the NEXT
    ``create_app()`` call (the next test's ``client`` fixture) resets it back
    to the real shipped default via ``app.py``'s own startup wiring."""
    configure_submitters(
        SubmitterAllowlist.from_list(
            [
                {
                    "log_id": log_id,
                    "pubkey_hex": pubkey.hex(),
                    "accumulator": accumulator,
                    "rate_limit_per_min": rate_limit_per_min,
                    "wire_form": wire_form,
                }
            ]
        )
    )


def test_real_shipped_config_enrolls_trace_registry_with_foreign_grade():
    """Pins the ACTUAL committed config file, not a synthetic one: the
    exact identity Imran provided (2026-09-01) must be the one that ships."""
    allowlist = SubmitterAllowlist.load(DEFAULT_CONFIG_PATH)
    entry = allowlist.get(_TRACE_REGISTRY_LOG_ID)
    assert entry is not None, "trace-registry/v1 is not enrolled in the shipped config"
    assert entry.pubkey.hex() == _TRACE_REGISTRY_PUBKEY_HEX
    assert entry.accumulator == ACCUMULATOR_FOREIGN
    assert entry.grade == GRADE_OBSERVED_ONLY
    # AgenTrust's pipeline mints json-ed25519, not COSE_Sign1 -- see
    # checkpoint_submitters.json's _comment (added 2026-09-02).
    assert entry.wire_form == WIRE_FORM_JSON_ED25519
    assert entry.field_map is not None  # identity-filled -- verified against their real field set


def test_enrolled_submission_signed_by_pinned_key_accepted_with_grade(client, agentrust_key):
    """iss contains a "/" and
    the subject pattern `<iss>#<log_size>` -- both flow through unchanged;
    this is the honest, correctly-signed enrolled submission."""
    _enroll(client, log_id=_TRACE_REGISTRY_LOG_ID, pubkey=agentrust_key.public_key().public_bytes_raw())
    cose = _checkpoint_cose(
        agentrust_key, log_id=_TRACE_REGISTRY_LOG_ID, mmr_size=42,
        new_peaks=_peaks_for(f"{_TRACE_REGISTRY_LOG_ID}-42"),
    )
    status, body = _post_checkpoint(client, cose)
    assert status == 200, body
    assert body["grade"] == GRADE_OBSERVED_ONLY


def test_enrolled_native_mmr_submitter_gets_mmr_verified_grade(client, agentrust_key):
    _enroll(
        client, log_id="some-native-log", pubkey=agentrust_key.public_key().public_bytes_raw(),
        accumulator=ACCUMULATOR_NATIVE_MMR,
    )
    cose = _checkpoint_cose(
        agentrust_key, log_id="some-native-log", mmr_size=1, new_peaks=_peaks_for("native-1"),
    )
    status, body = _post_checkpoint(client, cose)
    assert status == 200, body
    assert body["grade"] == GRADE_MMR_VERIFIED


def test_non_enrolled_log_id_stays_open_even_with_allowlist_configured(client, key, agentrust_key):
    """Regression guard: enrolling trace-registry/v1 must not gate any OTHER
    log_id -- a default capsule-emit client using its own arbitrary log_id
    and self-asserted kid keeps working exactly as before enrollment."""
    _enroll(client, log_id=_TRACE_REGISTRY_LOG_ID, pubkey=agentrust_key.public_key().public_bytes_raw())
    cose = _checkpoint_cose(key, log_id="some-other-log", mmr_size=10, new_peaks=_peaks_for("other-10"))
    status, body = _post_checkpoint(client, cose)
    assert status == 200, body
    assert body["grade"] is None


def test_checkpoint_signed_by_unenrolled_key_but_claiming_enrolled_iss_rejects_401(client, key, agentrust_key):
    """The core protection: enrolling trace-registry/v1 pins verification to
    AgenTrust's key. A checkpoint claiming iss=trace-registry/v1 but signed
    (and self-asserting kid) with a DIFFERENT, unenrolled key must be
    rejected -- proves the self-asserted kid is ignored for an enrolled
    iss, not merely re-trusted."""
    _enroll(client, log_id=_TRACE_REGISTRY_LOG_ID, pubkey=agentrust_key.public_key().public_bytes_raw())
    impostor_key = key  # a completely different, unenrolled keypair
    cose = _checkpoint_cose(
        impostor_key, log_id=_TRACE_REGISTRY_LOG_ID, mmr_size=7,
        new_peaks=_peaks_for(f"{_TRACE_REGISTRY_LOG_ID}-impostor-7"),
    )
    status, body = _post_checkpoint(client, cose)
    assert status == 401, body
    assert "signature" in body["detail"].lower()


def test_tampered_signature_under_enrolled_iss_rejects_with_signature_error(client, agentrust_key):
    """A locally-constructed COSE_Sign1 carrying iss=trace-registry/v1 whose
    signature bytes don't verify (here: payload tampered post-signing, same
    technique as test_invalid_signature_refused_401_and_never_countersigned
    above) rejects with a signature error -- proving the PINNED key is what
    gets checked, not merely "was this well-formed"."""
    _enroll(client, log_id=_TRACE_REGISTRY_LOG_ID, pubkey=agentrust_key.public_key().public_bytes_raw())
    cose = _checkpoint_cose(
        agentrust_key, log_id=_TRACE_REGISTRY_LOG_ID, mmr_size=98,
        new_peaks=_peaks_for(f"{_TRACE_REGISTRY_LOG_ID}-100"),
    )
    tampered = _tamper_payload(
        cose,
        _checkpoint_claims(mmr_size=999, new_peaks=_peaks_for(f"{_TRACE_REGISTRY_LOG_ID}-999")),
    )
    status, body = _post_checkpoint(client, tampered)
    assert status == 401, body
    assert "signature" in body["detail"].lower()


def test_unknown_unenrolled_log_id_impersonation_still_rejects_cleanly(client, key, agentrust_key):
    """A checkpoint self-signed end-to-end (valid signature under ITS OWN
    self-asserted kid) but claiming the enrolled trace-registry/v1 identity
    with a key that was never enrolled -- still rejects cleanly (401, never
    a 500, never silently accepted as AgenTrust's stamp)."""
    _enroll(client, log_id=_TRACE_REGISTRY_LOG_ID, pubkey=agentrust_key.public_key().public_bytes_raw())
    unknown_key = Ed25519PrivateKey.generate()
    cose = _checkpoint_cose(
        unknown_key, log_id=_TRACE_REGISTRY_LOG_ID, mmr_size=3,
        new_peaks=_peaks_for(f"{_TRACE_REGISTRY_LOG_ID}-unknown-3"),
    )
    status, body = _post_checkpoint(client, cose)
    assert status == 401, body


def test_grade_is_not_part_of_the_signing_body_or_digest(client, agentrust_key):
    """grade must be purely informational -- an enrolled submission's
    entry_hash/digest is identical to what a non-enrolled submission with
    the same 9 CheckpointRecord fields would produce, so a relying party
    who only holds the 9-field record (no grade) can still recompute
    entry_hash independently (see CheckpointStampResponse's own docstring)."""
    _enroll(client, log_id=_TRACE_REGISTRY_LOG_ID, pubkey=agentrust_key.public_key().public_bytes_raw())
    new_peaks = _peaks_for(f"{_TRACE_REGISTRY_LOG_ID}-55")
    cose = _checkpoint_cose(agentrust_key, log_id=_TRACE_REGISTRY_LOG_ID, mmr_size=55, new_peaks=new_peaks)
    expected = _expected_record(
        log_id=_TRACE_REGISTRY_LOG_ID, mmr_size=55, new_peaks=new_peaks,
        key_id=agentrust_key.public_key().public_bytes_raw().hex(),
    )
    status, body = _post_checkpoint(client, cose)
    assert status == 200, body
    assert body["entry_hash"] == _entry_hash(expected)


def test_per_submitter_rate_limit_429_independent_of_global_limiter(client, agentrust_key, monkeypatch):
    """The global _POST_LIMITER budget (300/min) is untouched; a submitter's
    OWN configured rate_limit_per_min is a SEPARATE, additional budget."""
    monkeypatch.setattr(
        "capsule_anchor.anchoring.router._POST_LIMITER",
        _SlidingWindowLimiter(max_calls=100, window_s=60.0),
    )
    _enroll(
        client, log_id=_TRACE_REGISTRY_LOG_ID, pubkey=agentrust_key.public_key().public_bytes_raw(),
        rate_limit_per_min=1,
    )
    cose1 = _checkpoint_cose(
        agentrust_key, log_id=_TRACE_REGISTRY_LOG_ID, mmr_size=1, new_peaks=_peaks_for("rl-1"),
    )
    cose2 = _checkpoint_cose(
        agentrust_key, log_id=_TRACE_REGISTRY_LOG_ID, mmr_size=3, new_peaks=_peaks_for("rl-2"),
        prev_size=1, prev_peaks=_peaks_for("rl-1"),
    )
    s1, b1 = _post_checkpoint(client, cose1)
    second = client.post("/checkpoints", content=cose2, headers={"Content-Type": _CLL_CONTENT_TYPE})
    assert s1 == 200, b1
    assert second.status_code == 429, second.text
    assert second.headers["retry-after"] == "60"


# --- read-back-by-log_id + equivocation flag (GET /checkpoints/{log_id}) -----
#
# POST /checkpoints alone gives a watcher
# no way to ask "what's the last checkpoint you witnessed for log_id X?" --
# these cover the queryable read-back surface and its equivocation flag
# (loud-surface detection of two DIFFERENT roots at the SAME position; see
# the module docstring's scope line -- refusing the write is a stage-2
# follow-up, NOT this surface's job -- both submissions below still 200).


def test_readback_unknown_log_id_404(client):
    resp = client.get("/checkpoints/never-seen-log")
    assert resp.status_code == 404


def test_readback_returns_last_checkpoint_claims_and_receipt(client, key):
    new_peaks = _peaks_for("log-RB-10", _peak_count(10))
    cose = _checkpoint_cose(key, log_id="log-RB", mmr_size=10, new_peaks=new_peaks)
    post_status, post_body = _post_checkpoint(client, cose)
    assert post_status == 200, post_body

    resp = client.get("/checkpoints/log-RB", headers=signed_read_headers(key, "log-RB"))
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["log_id"] == "log-RB"
    assert body["mmr_size"] == 10
    assert body["root"] == _root_from_peaks(new_peaks).hex()
    assert body["key_id"] == key.public_key().public_bytes_raw().hex()
    assert body["grade"] is None  # non-enrolled log_id
    assert body["entry_hash"] == post_body["entry_hash"]
    assert body["receipt_b64"] == post_body["receipt_b64"]
    assert body["equivocations"] == []  # single checkpoint -- clean


def test_readback_reflects_enrolled_submitters_grade(client, agentrust_key):
    """log_id with a "/" round-trips
    through the :path route converter, and the countersign grade -- only
    ever returned on the original POST response before this task -- is now
    queryable later too (deliverable 1: bytes/claims AND grade)."""
    _enroll(client, log_id=_TRACE_REGISTRY_LOG_ID, pubkey=agentrust_key.public_key().public_bytes_raw())
    cose = _checkpoint_cose(
        agentrust_key, log_id=_TRACE_REGISTRY_LOG_ID, mmr_size=4,
        new_peaks=_peaks_for(f"{_TRACE_REGISTRY_LOG_ID}-rb-5"),
    )
    post_status, post_body = _post_checkpoint(client, cose)
    assert post_status == 200, post_body
    assert post_body["grade"] == GRADE_OBSERVED_ONLY

    resp = client.get(
        f"/checkpoints/{_TRACE_REGISTRY_LOG_ID}",
        headers=signed_read_headers(agentrust_key, _TRACE_REGISTRY_LOG_ID),
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["grade"] == GRADE_OBSERVED_ONLY


@pytest.mark.usefixtures("warn_policy")
def test_readback_tracks_the_most_recently_witnessed_position(client, key):
    peaks_10 = _peaks_for("log-RB2-10")
    cose1 = _checkpoint_cose(key, log_id="log-RB2", mmr_size=10, new_peaks=peaks_10)
    cose2 = _checkpoint_cose(
        key, log_id="log-RB2", mmr_size=19, new_peaks=_peaks_for("log-RB2-20"),
        prev_size=10, prev_peaks=peaks_10, issued_at="2026-08-26T00:10:00Z",
    )
    assert _post_checkpoint(client, cose1)[0] == 200
    assert _post_checkpoint(client, cose2)[0] == 200

    body = client.get("/checkpoints/log-RB2", headers=signed_read_headers(key, "log-RB2")).json()
    # 19 came without a consistency proof, so it is listed and is not the state.
    assert (body["mmr_size"], [u["mmr_size"] for u in body["unproven"]]) == (10, [19])
    assert body["equivocations"] == []


@pytest.mark.usefixtures("warn_policy")
def test_two_checkpoints_same_position_different_root_flag_equivocation(client, key):
    """THE loud-surface case: two DIFFERENT roots submitted for the exact
    SAME (log_id, mmr_size). The write path accepts BOTH -- refusing at the
    write boundary is a stage-2 follow-up, not this task (see module
    docstring's scope line) -- but the read surface must surface the fork
    loudly, which is the launch claim's proof."""
    peaks_a = _peaks_for("log-EQ-100-a", _peak_count(98))
    peaks_b = _peaks_for("log-EQ-100-b", _peak_count(98))
    cose_a = _checkpoint_cose(key, log_id="log-EQ", mmr_size=98, new_peaks=peaks_a)
    cose_b = _checkpoint_cose(
        key, log_id="log-EQ", mmr_size=98, new_peaks=peaks_b, issued_at="2026-08-26T00:05:00Z",
    )
    status_a, body_a = _post_checkpoint(client, cose_a)
    status_b, body_b = _post_checkpoint(client, cose_b)
    assert status_a == 200, body_a
    assert status_b == 200, body_b  # write boundary does NOT refuse (scope line)
    assert body_a["entry_hash"] != body_b["entry_hash"]

    body = client.get("/checkpoints/log-EQ", headers=signed_read_headers(key, "log-EQ")).json()
    # the FIRST-seen root is preserved as "last" -- never silently
    # overwritten by a later conflicting submission
    assert body["root"] == _root_from_peaks(peaks_a).hex()
    assert len(body["equivocations"]) == 1
    eq = body["equivocations"][0]
    assert eq["mmr_size"] == 98
    assert eq["first"]["root"] == _root_from_peaks(peaks_a).hex()
    assert eq["conflicting"]["root"] == _root_from_peaks(peaks_b).hex()
    assert eq["first"]["entry_hash"] == body_a["entry_hash"]
    assert eq["conflicting"]["entry_hash"] == body_b["entry_hash"]


def test_resubmitting_the_same_checkpoint_does_not_flag_equivocation(client, key):
    """Idempotent resubmission (identical bytes, identical root) at the SAME
    position is NOT a fork -- must stay clean (this is the "single ->
    clean" acceptance case, exercised via the idempotent-resubmit path)."""
    cose = _checkpoint_cose(key, log_id="log-EQ2", mmr_size=31, new_peaks=_peaks_for("log-EQ2-30"))
    assert _post_checkpoint(client, cose)[0] == 200
    assert _post_checkpoint(client, cose)[0] == 200

    body = client.get("/checkpoints/log-EQ2").json()
    assert body["equivocations"] == []


@pytest.mark.usefixtures("warn_policy")
def test_equivocation_at_an_older_position_does_not_shadow_the_latest_checkpoint(client, key):
    """An equivocation flagged at an EARLIER position must not hide behind
    (or corrupt) the honestly-advanced latest checkpoint -- both surface:
    mmr_size/root still reflect the latest honest state, equivocations
    still lists the older fork."""
    peaks_10a = _peaks_for("log-EQ3-10-a")
    peaks_10b = _peaks_for("log-EQ3-10-b")
    cose_10a = _checkpoint_cose(key, log_id="log-EQ3", mmr_size=10, new_peaks=peaks_10a)
    cose_10b = _checkpoint_cose(
        key, log_id="log-EQ3", mmr_size=10, new_peaks=peaks_10b, issued_at="2026-08-26T00:05:00Z",
    )
    cose_20 = _checkpoint_cose(
        key, log_id="log-EQ3", mmr_size=19, new_peaks=_peaks_for("log-EQ3-20"),
        prev_size=10, prev_peaks=peaks_10a, issued_at="2026-08-26T00:10:00Z",
    )
    assert _post_checkpoint(client, cose_10a)[0] == 200
    assert _post_checkpoint(client, cose_10b)[0] == 200
    assert _post_checkpoint(client, cose_20)[0] == 200

    body = client.get("/checkpoints/log-EQ3", headers=signed_read_headers(key, "log-EQ3")).json()
    assert (body["mmr_size"], [u["mmr_size"] for u in body["unproven"]]) == (10, [19])
    assert len(body["equivocations"]) == 1
    assert body["equivocations"][0]["mmr_size"] == 10


def test_per_submitter_rate_limit_does_not_affect_non_enrolled_log_ids(client, key, agentrust_key):
    """The per-submitter budget is scoped to the enrolled log_id only -- an
    unrelated, non-enrolled log_id is unaffected even after the enrolled
    submitter's own budget is exhausted."""
    _enroll(
        client, log_id=_TRACE_REGISTRY_LOG_ID, pubkey=agentrust_key.public_key().public_bytes_raw(),
        rate_limit_per_min=1,
    )
    cose_enrolled = _checkpoint_cose(
        agentrust_key, log_id=_TRACE_REGISTRY_LOG_ID, mmr_size=1, new_peaks=_peaks_for("rl-scope-1"),
    )
    s1, b1 = _post_checkpoint(client, cose_enrolled)
    assert s1 == 200, b1

    cose_other = _checkpoint_cose(key, log_id="unrelated-log", mmr_size=1, new_peaks=_peaks_for("rl-scope-2"))
    s2, b2 = _post_checkpoint(client, cose_other)
    assert s2 == 200, b2


# --- json-ed25519 enrolled submitters: POST /checkpoints, JSON content type --
#
# An enrolled entry may DECLARE wire_form=json-ed25519 instead of the default
# cose -- for a submitter (AgenTrust's trace-registry) whose own pipeline
# mints the CLL CheckpointRecord as deterministic JSON + a bare Ed25519
# signature. Sending Content-Type: application/cll-checkpoint+json routes
# here instead of the COSE path above; every COSE test above is unaffected
# (still the default when the header names cbor or is absent).

_JSON_CONTENT_TYPE = "application/cll-checkpoint+json"


def _json_signing_body(cp: dict) -> bytes:
    fields = ("v", "kind", "log_id", "mmr_size", "root", "prev_size", "prev_root", "key_id", "timestamp")
    body = {k: cp[k] for k in fields}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def _json_checkpoint(
    key: Ed25519PrivateKey,
    *,
    log_id: str,
    mmr_size: int,
    prev_size: int = 0,
    root: str | None = None,
    prev_root: str = "",
    key_id: str | None = None,
    timestamp: str = "2026-09-02T00:00:00Z",
    kind: str = "mmr_checkpoint",
    v: int = 1,
) -> dict:
    """Build a JSON CheckpointRecord + Ed25519 signature FROM SCRATCH --
    same discipline as ``_checkpoint_cose`` above: this file must exercise
    verifying what a STRANGER's bytes claim, never a shared builder agreeing
    with itself. Mirrors trace_verify._checkpoint.CheckpointRecord exactly
    (verified against their live checkpoint 1 in test_checkpoint_json.py)."""
    cp = {
        "v": v,
        "kind": kind,
        "log_id": log_id,
        "mmr_size": mmr_size,
        "root": root or ("a" * 64),
        "prev_size": prev_size,
        "prev_root": prev_root,
        "key_id": key_id or key.public_key().public_bytes_raw().hex(),
        "timestamp": timestamp,
    }
    digest = hashlib.sha256(_json_signing_body(cp)).hexdigest()
    cp["signature"] = key.sign(digest.encode("ascii")).hex()
    return cp


def _post_json_checkpoint(client: TestClient, cp: dict) -> tuple[int, dict]:
    resp = client.post(
        "/checkpoints", content=json.dumps(cp), headers={"Content-Type": _JSON_CONTENT_TYPE}
    )
    return resp.status_code, (resp.json() if resp.content else {})


def test_json_enrolled_submission_accepted_with_grade(client, agentrust_key):
    _enroll(
        client, log_id=_TRACE_REGISTRY_LOG_ID, pubkey=agentrust_key.public_key().public_bytes_raw(),
        wire_form=WIRE_FORM_JSON_ED25519,
    )
    cp = _json_checkpoint(agentrust_key, log_id=_TRACE_REGISTRY_LOG_ID, mmr_size=1)
    status, body = _post_json_checkpoint(client, cp)
    assert status == 200, body
    assert body["grade"] == GRADE_OBSERVED_ONLY
    assert body["receipt_b64"]


def test_json_real_live_checkpoint_1_accepted_end_to_end(client):
    """The exact bytes AgenTrust's trace-registry actually published as
    checkpoint 1 (agentrust-io/trace-registry upstream commit 55e1270,
    registry/2026/09/01.ndjson .mmr_checkpoint) -- run through the REAL
    committed config (not a synthetic allowlist), proving the shipped
    config + this code accept what their pipeline actually produced."""
    live_config = SubmitterAllowlist.load(DEFAULT_CONFIG_PATH)
    configure_submitters(live_config)
    cp = {
        "v": 1,
        "kind": "mmr_checkpoint",
        "log_id": "trace-registry/v1",
        "mmr_size": 1,
        "root": "3af8ddf2c1f429bb4fc670437e48640887f60de809b18f8ccea55fefb0c6639a",
        "prev_size": 0,
        "prev_root": "",
        "key_id": "bc133259c094f63694b4ec48a295d7501a9a0cd536df5631fb4663c155f7bc90",
        "timestamp": "2026-09-01T21:39:37Z",
        "signature": (
            "a1ad25e2fd8f56e9c07a345fd5bde66f950afffc9d55af91f586cef1840c4ad"
            "cd992fc1e277c94f26fb673c0e0ad51a6fcff2e22cd58806133416d4c5c3e930e"
        ),
    }
    status, body = _post_json_checkpoint(client, cp)
    assert status == 200, body
    assert body["grade"] == GRADE_OBSERVED_ONLY


def test_json_unknown_key_claiming_enrolled_iss_rejects_401(client, key, agentrust_key):
    """The core protection, JSON form: a checkpoint claiming
    trace-registry/v1 but signed (and self-asserting key_id) by a
    DIFFERENT, unenrolled key must be rejected -- the pinned key is what's
    checked, not the self-asserted key_id."""
    _enroll(
        client, log_id=_TRACE_REGISTRY_LOG_ID, pubkey=agentrust_key.public_key().public_bytes_raw(),
        wire_form=WIRE_FORM_JSON_ED25519,
    )
    impostor_key = key
    cp = _json_checkpoint(impostor_key, log_id=_TRACE_REGISTRY_LOG_ID, mmr_size=1)
    status, body = _post_json_checkpoint(client, cp)
    assert status == 401, body
    assert "pinned" in body["detail"].lower()


def test_json_bad_signature_rejects_401(client, agentrust_key):
    _enroll(
        client, log_id=_TRACE_REGISTRY_LOG_ID, pubkey=agentrust_key.public_key().public_bytes_raw(),
        wire_form=WIRE_FORM_JSON_ED25519,
    )
    cp = _json_checkpoint(agentrust_key, log_id=_TRACE_REGISTRY_LOG_ID, mmr_size=1)
    cp["signature"] = ("0" if cp["signature"][0] != "0" else "1") + cp["signature"][1:]
    status, body = _post_json_checkpoint(client, cp)
    assert status == 401, body


def test_json_form_refused_for_a_cose_declared_enrolled_submitter(client, agentrust_key):
    """An entry enrolled WITHOUT wire_form=json-ed25519 (the default, cose)
    must NOT accept a JSON submission just because the log_id is enrolled --
    the declared form gates it, not enrollment alone."""
    _enroll(client, log_id=_TRACE_REGISTRY_LOG_ID, pubkey=agentrust_key.public_key().public_bytes_raw())
    cp = _json_checkpoint(agentrust_key, log_id=_TRACE_REGISTRY_LOG_ID, mmr_size=1)
    status, body = _post_json_checkpoint(client, cp)
    assert status == 400, body
    assert "json-ed25519" in body["detail"]


def test_json_form_refused_for_a_non_enrolled_log_id(client, key):
    """JSON form never falls back to the retired open self-asserted-key_id
    behavior -- a log_id with NO enrollment at all is refused by name, not
    silently accepted."""
    cp = _json_checkpoint(key, log_id="nobody-enrolled-this/v1", mmr_size=1)
    status, body = _post_json_checkpoint(client, cp)
    assert status == 400, body
    assert "json-ed25519" in body["detail"]


def test_json_missing_field_refused_400(client, agentrust_key):
    _enroll(
        client, log_id=_TRACE_REGISTRY_LOG_ID, pubkey=agentrust_key.public_key().public_bytes_raw(),
        wire_form=WIRE_FORM_JSON_ED25519,
    )
    cp = _json_checkpoint(agentrust_key, log_id=_TRACE_REGISTRY_LOG_ID, mmr_size=1)
    del cp["timestamp"]
    status, body = _post_json_checkpoint(client, cp)
    assert status == 400, body


def test_default_content_type_still_routes_to_cose_path(client, agentrust_key):
    """Regression guard: omitting the Content-Type header (or sending the
    cbor one) is UNCHANGED by this work -- always the COSE path. JSON
    acceptance is ADDITIVE (item 1: "SAME pinned key, grade UNCHANGED") --
    declaring wire_form=json-ed25519 does not take away a submitter's
    ability to also send a correctly-signed COSE_Sign1 statement; the SAME
    pinned key verifies either wire on the ACCEPT path. (The conformance
    CHECKER's declared-form dispatch, exercised in
    test_cross_witness_conformance.py, is the place per-submitter form is
    enforced for READING/grading -- see checker.check_checkpoint_wire.)"""
    _enroll(
        client, log_id=_TRACE_REGISTRY_LOG_ID, pubkey=agentrust_key.public_key().public_bytes_raw(),
        wire_form=WIRE_FORM_JSON_ED25519,
    )
    cose = _checkpoint_cose(
        agentrust_key, log_id=_TRACE_REGISTRY_LOG_ID, mmr_size=1, new_peaks=_peaks_for("cose-still-works"),
    )
    status, body = _post_checkpoint(client, cose)  # explicit cose content-type, as every COSE test above sends
    assert status == 200, body
    assert body["grade"] == GRADE_OBSERVED_ONLY


def test_json_bytes_sent_with_no_content_type_treated_as_cose_and_fails_cleanly(client, agentrust_key):
    """A JSON body posted WITHOUT the json content type is never silently
    accepted as JSON -- it's routed to the COSE decoder (the default) and
    fails there cleanly (never a 500)."""
    _enroll(
        client, log_id=_TRACE_REGISTRY_LOG_ID, pubkey=agentrust_key.public_key().public_bytes_raw(),
        wire_form=WIRE_FORM_JSON_ED25519,
    )
    cp = _json_checkpoint(agentrust_key, log_id=_TRACE_REGISTRY_LOG_ID, mmr_size=1)
    resp = client.post("/checkpoints", content=json.dumps(cp))  # no Content-Type header
    assert resp.status_code == 400
    assert resp.status_code != 500


# --- observed-only replaces countersigned-observed ---
#
# A witness registers and timestamps; it does not countersign. The foreign-
# accumulator grade is now emitted as ``observed-only``. Receipts issued
# before the rename keep their signed ``countersigned-observed`` bytes, and
# every reader keeps accepting that label with the same meaning.

from capsule_anchor.anchoring.checkpoint_cose import parse_and_verify_checkpoint_cose  # noqa: E402
from capsule_anchor.anchoring.router import get_service, get_submitters  # noqa: E402
from capsule_anchor.anchoring.submitters import (  # noqa: E402
    GRADE_COUNTERSIGNED_OBSERVED_LEGACY,
    is_observed_only,
    normalize_grade,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey  # noqa: E402
from cryptography.hazmat.primitives.serialization import PublicFormat  # noqa: E402
from scitt_cose.receipt import HDR_GRADE, verify_receipt  # noqa: E402


def _verified_receipt_grade(client: TestClient, receipt_b64: str, entry_hash: str) -> str | None:
    """Verify the receipt offline under the witness's published key and
    return the grade it signed, read only from a receipt that verifies."""
    pubkey_hex = client.get("/anchor/authority-pubkey").json()["pubkey_hex"]
    pem = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pubkey_hex)).public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
    )
    result = verify_receipt(base64.b64decode(receipt_b64), leaf_entry_hex=entry_hash, log_public_key_pem=pem)
    assert result.ok, result.errors
    return result.protected_header_ext.get(HDR_GRADE)


def test_new_foreign_receipt_carries_observed_only_never_the_legacy_label(client, agentrust_key):
    _enroll(client, log_id=_TRACE_REGISTRY_LOG_ID, pubkey=agentrust_key.public_key().public_bytes_raw())
    cose = _checkpoint_cose(
        agentrust_key, log_id=_TRACE_REGISTRY_LOG_ID, mmr_size=7, new_peaks=_peaks_for("rename-new-7"),
    )
    status, body = _post_checkpoint(client, cose)
    assert status == 200, body
    assert body["grade"] == "observed-only"
    assert _verified_receipt_grade(client, body["receipt_b64"], body["entry_hash"]) == "observed-only"
    assert b"countersigned" not in base64.b64decode(body["receipt_b64"])


def test_receipt_issued_under_the_legacy_label_still_verifies_and_reads_back(client, agentrust_key):
    """Simulate a checkpoint the witness registered before the rename: the
    same parse the route runs, registered with the label the old witness
    signed. Its receipt must keep verifying; a resubmission must return that
    same receipt with the grade it actually carries (never a label the
    receipt does not hold); the read-back surface must report it unchanged;
    and every reader must read it as the same meaning as observed-only."""
    _enroll(client, log_id=_TRACE_REGISTRY_LOG_ID, pubkey=agentrust_key.public_key().public_bytes_raw())
    cose = _checkpoint_cose(
        agentrust_key, log_id=_TRACE_REGISTRY_LOG_ID, mmr_size=9, new_peaks=_peaks_for("rename-old-9"),
    )
    cp = parse_and_verify_checkpoint_cose(cose, allowlist=get_submitters())
    assert cp["grade"] == "observed-only"
    old = get_service().witness_checkpoint({**cp, "grade": GRADE_COUNTERSIGNED_OBSERVED_LEGACY})
    old_receipt_b64 = base64.b64encode(old.receipt).decode("ascii")
    assert _verified_receipt_grade(client, old_receipt_b64, old.entry_hash) == "countersigned-observed"

    status, body = _post_checkpoint(client, cose)
    assert status == 200, body
    assert body["entry_hash"] == old.entry_hash
    assert base64.b64decode(body["receipt_b64"]) == old.receipt  # released bytes untouched
    assert body["grade"] == "countersigned-observed"
    assert _verified_receipt_grade(client, body["receipt_b64"], body["entry_hash"]) == body["grade"]
    assert normalize_grade(body["grade"]) == "observed-only"

    readback = client.get(
        f"/checkpoints/{_TRACE_REGISTRY_LOG_ID}",
        headers=signed_read_headers(agentrust_key, _TRACE_REGISTRY_LOG_ID),
    ).json()
    assert readback["grade"] == "countersigned-observed"
    assert is_observed_only(readback["grade"])


def test_cached_receipt_without_a_grade_is_not_reported_with_one(client, agentrust_key):
    """The checkpoint's digest already has a receipt from ``/register``, which
    signs no grade. The checkpoint is registered as a checkpoint, with a
    receipt of its own that signs its grade; the plain one is not reported
    with a grade it does not sign."""
    _enroll(client, log_id=_TRACE_REGISTRY_LOG_ID, pubkey=agentrust_key.public_key().public_bytes_raw())
    cose = _checkpoint_cose(
        agentrust_key, log_id=_TRACE_REGISTRY_LOG_ID, mmr_size=4, new_peaks=_peaks_for("rename-reg-5"),
    )
    cp = parse_and_verify_checkpoint_cose(cose, allowlist=get_submitters())
    first = client.post("/register", json={"capsule_id": _checkpoint_digest(cp)})
    assert first.status_code == 200, first.text

    status, body = _post_checkpoint(client, cose)
    assert status == 200, body
    assert body["receipt_b64"] != first.json()["receipt_b64"]
    assert body["grade"] == "observed-only"
    assert _receipt_protected_header(first.json()["receipt_b64"]).get(_COSE_GRADE_LABEL) is None
    readback = client.get(
        f"/checkpoints/{_TRACE_REGISTRY_LOG_ID}",
        headers=signed_read_headers(agentrust_key, _TRACE_REGISTRY_LOG_ID),
    ).json()
    assert readback["grade"] == "observed-only"


def test_normalize_grade_maps_only_the_legacy_label():
    assert normalize_grade("countersigned-observed") == "observed-only"
    assert normalize_grade("observed-only") == "observed-only"
    assert normalize_grade("mmr-verified") == "mmr-verified"
    assert normalize_grade(None) is None
    assert is_observed_only("countersigned-observed")
    assert is_observed_only("observed-only")
    assert not is_observed_only("mmr-verified")
    assert not is_observed_only(None)


@pytest.mark.parametrize(
    ("signed", "stored", "reported"),
    [
        # The signed label wins over what a record stored.
        (GRADE_COUNTERSIGNED_OBSERVED_LEGACY, "observed-only", "countersigned-observed"),
        # A receipt that signs no grade leaves the stored one standing.
        (None, "countersigned-observed", "countersigned-observed"),
    ],
)
def test_readback_of_a_historical_record(client, agentrust_key, monkeypatch, signed, stored, reported):
    _enroll(client, log_id=_TRACE_REGISTRY_LOG_ID, pubkey=agentrust_key.public_key().public_bytes_raw())
    cose = _checkpoint_cose(
        agentrust_key, log_id=_TRACE_REGISTRY_LOG_ID, mmr_size=3, new_peaks=_peaks_for("rename-hist-3"),
    )
    cp = parse_and_verify_checkpoint_cose(cose, allowlist=get_submitters())
    svc = get_service()
    svc.witness_checkpoint({**cp, "grade": signed})
    record = svc._store.get_last_checkpoint_record(_TRACE_REGISTRY_LOG_ID)
    monkeypatch.setattr(svc._store, "get_last_checkpoint_record", lambda *_: {**record, "grade": stored})
    assert svc.get_checkpoint_readback(_TRACE_REGISTRY_LOG_ID)["grade"] == reported


# --- the header set an outside verifier agreed to --------------------------------

_HEADER_SET_CHANGED = (
    "The Receipt header set changed. A verifier outside this repository accepts only "
    "the fields it reviewed: before this ships, follow OPERATOR_GUIDE.md, "
    "'Before a change to a Receipt's headers'."
)


def _assert_header_set(protected: dict, labels: set[int]) -> None:
    assert set(protected) == labels, _HEADER_SET_CHANGED
    assert set(protected[HDR_CWT_CLAIMS]) == {1, 2, 6}, _HEADER_SET_CHANGED
    assert protected[1] == -19, _HEADER_SET_CHANGED


def test_receipt_header_set_for_the_json_form_trace_registry_submits(client, agentrust_key):
    """What ``trace-registry`` receives (capsule-anchor#231)."""
    _enroll(
        client, log_id=_TRACE_REGISTRY_LOG_ID, pubkey=agentrust_key.public_key().public_bytes_raw(),
        wire_form=WIRE_FORM_JSON_ED25519,
    )
    status, body = _post_json_checkpoint(
        client, _json_checkpoint(agentrust_key, log_id=_TRACE_REGISTRY_LOG_ID, mmr_size=1)
    )
    assert status == 200, body
    _assert_header_set(_receipt_protected_header(body["receipt_b64"]), {1, 4, 15, 395, -65537})


def test_receipt_header_set_for_a_first_cose_checkpoint(client, agentrust_key):
    """The COSE form also carries ``cll-continuity`` (-65538)."""
    _enroll(client, log_id=_TRACE_REGISTRY_LOG_ID, pubkey=agentrust_key.public_key().public_bytes_raw())
    cose = _checkpoint_cose(
        agentrust_key, log_id=_TRACE_REGISTRY_LOG_ID, mmr_size=1, new_peaks=_peaks_for("header-set-1")
    )
    status, body = _post_checkpoint(client, cose)
    assert status == 200, body
    _assert_header_set(
        _receipt_protected_header(body["receipt_b64"]), {1, 4, 15, 395, -65537, -65538}
    )


def test_receipt_header_set_with_every_optional_field():
    """Every label ``build_cose_receipt`` can sign, continuity included."""
    receipt = build_cose_receipt(
        tree_size=1,
        leaf_index=0,
        audit_path=[],
        root=bytes(32),
        sign=lambda _: bytes(64),
        iat=1,
        grade=GRADE_OBSERVED_ONLY,
        continuity=(1, bytes(32)),
        iss="did:web:witness.example",
        sub="log#1",
        kid=bytes(32),
    )
    _assert_header_set(cbor2.loads(cbor2.loads(receipt).value[0]), {1, 4, 15, 395, -65537, -65538})


# --- CAPSULE_ANCHOR_REGISTER_CHECKS on /transparency/register-statement ---

_CAPSULE_ID = "application/agent-action-capsule-id"
_REGISTER_URL = "/transparency/register-statement"


def _checks_client(monkeypatch, setting: str | None) -> TestClient:
    if setting is None:
        monkeypatch.delenv("CAPSULE_ANCHOR_REGISTER_CHECKS", raising=False)
    else:
        monkeypatch.setenv("CAPSULE_ANCHOR_REGISTER_CHECKS", setting)
    return TestClient(create_app())


def _sign1(header: dict, payload: bytes, key: Ed25519PrivateKey | None = None) -> bytes:
    protected = cbor2.dumps(header, canonical=True)
    signature = (
        key.sign(cbor2.dumps(["Signature1", protected, b"", payload])) if key else bytes(64)
    )
    return cbor2.dumps(cbor2.CBORTag(18, [protected, {}, payload, signature]))


def _register_statement(client: TestClient, statement: bytes):
    return client.post(_REGISTER_URL, json={"signed_statement_b64": base64.b64encode(statement).decode()})


def _unsigned_checkpoint() -> bytes:
    key = Ed25519PrivateKey.generate().public_key()
    kid = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    header = {1: -19, 3: _CLL_CONTENT_TYPE, 4: kid, 15: {1: "victim", 2: "victim"}}
    return _sign1(header, cbor2.dumps({"kind": "cll-checkpoint"}))


def _bare_envelope() -> bytes:
    return _sign1({1: -19, 3: _CAPSULE_ID, 4: bytes(32)}, bytes(32))


REFUSED = [
    (_unsigned_checkpoint, "signature", 401),
    (_bare_envelope, "producer-envelope", 400),
]


@pytest.mark.parametrize("statement,code,status", REFUSED)
def test_count_is_the_default_and_registers(monkeypatch, statement, code, status):
    client = _checks_client(monkeypatch, None)
    body = statement()
    assert _register_statement(client, body).status_code == 200
    assert get_service().register_checks_tally == {code: 1}
    # A statement already registered is answered from the log and not counted again.
    assert _register_statement(client, body).status_code == 200
    assert get_service().register_checks_tally == {code: 1}


@pytest.mark.parametrize("statement,code,status", REFUSED)
def test_refuse_writes_nothing(monkeypatch, statement, code, status):
    client = _checks_client(monkeypatch, "refuse")
    body = statement()
    before = get_service().log_size()
    assert _register_statement(client, body).status_code == status
    assert _register_statement(client, body).status_code == status
    assert get_service().log_size() == before


@pytest.mark.parametrize("setting", ["count", "refuse"])
def test_a_good_checkpoint_passes_and_a_wrong_key_header_does_not(monkeypatch, key, setting):
    client = _checks_client(monkeypatch, setting)
    good = _checkpoint_cose(key, log_id="good-log", mmr_size=1, subject="good-log")
    assert _register_statement(client, good).status_code == 200
    assert get_service().register_checks_tally == {}
    other = _checkpoint_cose(key, log_id="good-log", mmr_size=3, subject="good-log")
    response = client.post(
        _REGISTER_URL,
        json={"signed_statement_b64": base64.b64encode(other).decode()},
        headers={"Checkpoint-Key": "not-a-key"},
    )
    assert response.status_code == (200 if setting == "count" else 400)


@pytest.mark.parametrize("setting,status", [("count", 200), ("refuse", 403)])
def test_another_key_for_a_held_log_id(monkeypatch, key, setting, status):
    client = _checks_client(monkeypatch, setting)
    first = _checkpoint_cose(key, log_id="held-log", mmr_size=1, subject="held-log")
    assert _post_checkpoint(client, first)[0] == 200
    other = _checkpoint_cose(Ed25519PrivateKey.generate(), log_id="held-log", mmr_size=3, subject="held-log")
    assert _register_statement(client, other).status_code == status
    assert get_service().register_checks_tally == ({"log-key": 1} if setting == "count" else {})


def test_a_checkpoint_typed_as_a_capsule_id_is_held_to_the_checkpoint_rules(monkeypatch):
    client = _checks_client(monkeypatch, "refuse")
    header = {1: -19, 3: _CAPSULE_ID, 4: bytes(32), 15: {1: "victim", 2: "victim"}}
    body = _sign1(header, cbor2.dumps({"kind": "cll-checkpoint"}))
    # The checkpoint reader refuses its content type: a 400 where an envelope would have passed.
    assert _register_statement(client, body).status_code == 400


def test_trailing_bytes_and_untagged_arrays_are_not_read_as_checkpoints(monkeypatch):
    client = _checks_client(monkeypatch, "refuse")
    claims = cbor2.dumps({"kind": "cll-checkpoint"})
    for body in (_sign1({1: -19}, claims + b"\x00"), cbor2.dumps([b"", {}, claims, b""])):
        assert _register_statement(client, body).status_code == 200


def test_refuse_keeps_the_receipt_of_one_already_registered(monkeypatch):
    client = _checks_client(monkeypatch, "refuse")
    body = _bare_envelope()
    get_service().register_checks = "count"
    first = _register_statement(client, body).json()
    get_service().register_checks = "refuse"
    assert _register_statement(client, body).json()["receipt_b64"] == first["receipt_b64"]


@pytest.mark.parametrize("setting", ["count", "refuse"])
def test_other_statements_register_unread(monkeypatch, setting):
    client = _checks_client(monkeypatch, setting)
    signed_statement = _sign1({1: -19, 3: _CAPSULE_ID, 4: bytes(32), 15: {1: "i", 2: "s"}}, bytes(32))
    anything = _sign1({1: -19}, b"not a checkpoint")
    for body in (signed_statement, anything, b"\x01\x02"):
        assert _register_statement(client, body).status_code == 200
    assert get_service().register_checks_tally == {}


def test_an_unknown_setting_stops_startup(monkeypatch):
    with pytest.raises(RuntimeError, match="CAPSULE_ANCHOR_REGISTER_CHECKS"):
        _checks_client(monkeypatch, "off")


# --- POST /entries and the key a log id is held for ---


def _post_entry(client: TestClient, cose_bytes: bytes):
    return client.post("/entries", content=cose_bytes, headers={"Content-Type": "application/cose"})


@pytest.mark.parametrize("setting,status", [("count", 201), ("refuse", 403)])
def test_entries_with_another_key_for_a_held_log_id(monkeypatch, key, setting, status):
    monkeypatch.setenv("CAPSULE_ANCHOR_ENTRIES_CHECKS", setting)
    client = TestClient(create_app())
    log_id = "held-log"
    first = _checkpoint_cose(key, log_id=log_id, mmr_size=1, subject=log_id)
    assert _post_checkpoint(client, first)[0] == 200
    assert _post_entry(client, first).status_code == 201
    other = _checkpoint_cose(Ed25519PrivateKey.generate(), log_id=log_id, mmr_size=3, subject=log_id)
    response = _post_entry(client, other)
    assert response.status_code == status
    tally = get_service().checkpoint_checks_tally
    if setting == "count":
        assert list(tally.values()) == [1]
    else:
        assert b"log_key_mismatch" in response.content
        assert not tally


@pytest.mark.parametrize("checkpoint_checks", ["count", "refuse"])
@pytest.mark.parametrize("register_checks", ["count", "refuse"])
def test_the_claim_checks_reach_register_statement_only_when_both_refuse(
    monkeypatch, key, checkpoint_checks, register_checks
):
    monkeypatch.setenv("CAPSULE_ANCHOR_CHECKPOINT_CHECKS", checkpoint_checks)
    client = _checks_client(monkeypatch, register_checks)
    body = _checkpoint_cose(key, log_id="claims-log", mmr_size=1, subject="claims-log", issued_at="yesterday")
    before = get_service().log_size()
    refused = checkpoint_checks == register_checks == "refuse"
    assert _register_statement(client, body).status_code == (400 if refused else 200)
    assert get_service().log_size() == before + (not refused)
    counted = (checkpoint_checks, register_checks) == ("refuse", "count")
    assert get_service().register_checks_tally == ({"checkpoint": 1} if counted else {})


def test_a_kid_refusal_is_a_signature_refusal(monkeypatch):
    monkeypatch.setenv("CAPSULE_ANCHOR_CHECKPOINT_CHECKS", "refuse")
    _checks_client(monkeypatch, "refuse")
    with pytest.raises(CheckpointSignatureError):
        get_service()._apply_register_checks(None, {"kid_refusal": "kid is not the pinned key"})


def test_counting_does_not_wait_for_a_writer(monkeypatch):
    _checks_client(monkeypatch, "count")
    service = get_service()
    with service._lock:
        counting = threading.Thread(target=service.count_register_refusal, args=("signature", "x"))
        counting.start()
        counting.join(timeout=5)
        assert not counting.is_alive()
    assert service.register_checks_tally == {"signature": 1}


@pytest.mark.parametrize("setting", ["count", "refuse"])
def test_an_issuer_ending_like_a_sub_log(monkeypatch, key, setting):
    monkeypatch.setenv("CAPSULE_ANCHOR_CHECKPOINT_CHECKS", setting)
    client = TestClient(create_app())
    body = _checkpoint_cose(key, log_id="https://a.example/logs/7", mmr_size=1, subject="https://a.example/logs/7")
    status, _ = _post_checkpoint(client, body)
    tally = get_service().checkpoint_checks_tally
    assert status == (200 if setting == "count" else 400)
    assert list(tally.values()) == ([1] if setting == "count" else [])
    policy = client.get("/transparency/registration-policy").json()
    assert ("checkpoint_issuer" in str(policy)) == (setting == "refuse")


@pytest.mark.parametrize(
    "issuer", ["https://a.example/logs/acme", "https://a.example/logs/7/team", "https://a.example/logs/7x"]
)
def test_an_issuer_with_logs_elsewhere_is_untouched(monkeypatch, key, issuer):
    monkeypatch.setenv("CAPSULE_ANCHOR_CHECKPOINT_CHECKS", "refuse")
    client = TestClient(create_app())
    body = _checkpoint_cose(key, log_id=issuer, mmr_size=1, subject=issuer)
    assert _post_checkpoint(client, body)[0] == 200


@pytest.mark.parametrize("register_checks,named", [("count", False), ("refuse", True)])
def test_the_policy_names_the_routes_that_refuse_that_issuer(monkeypatch, key, register_checks, named):
    monkeypatch.setenv("CAPSULE_ANCHOR_CHECKPOINT_CHECKS", "refuse")
    client = _checks_client(monkeypatch, register_checks)
    policy = client.get("/transparency/registration-policy").json()
    assert ("register-statement" in policy["acceptance_limits"]["checkpoint_issuer"]) == named
    body = _checkpoint_cose(key, log_id="/logs/7", mmr_size=1, subject="/logs/7")
    assert _post_checkpoint(client, body)[0] == 400


@pytest.mark.parametrize("register_checks", ["count", "refuse"])
def test_the_policy_says_a_bare_envelope_is_refused_not_verified(monkeypatch, register_checks):
    # what register-statement refuses does not depend on the /entries setting
    monkeypatch.setenv("CAPSULE_ANCHOR_ENTRIES_CHECKS", "count")
    client = _checks_client(monkeypatch, register_checks)
    statements = client.get("/transparency/registration-policy").json()["signed_statements"]
    assert ("checked" in statements) == (register_checks == "refuse")
    if register_checks == "refuse":
        assert "the continuity check of POST /checkpoints" in statements["checked"]
        assert "/entries" not in statements["checked"]
        assert statements["checked"].endswith("(a capsule-id content type without CWT iss and sub) is refused")


# --- every route that registers a checkpoint holds it to what is held ---

#: POST routes that register no checkpoint, so none can fork a log through them.
_NO_CHECKPOINT_ROUTES = {
    "/register",  # a 32-byte digest
    "/v1/digest",  # the same
    "/anchor/anchor",  # countersigned roots
    "/anchor/inclusion-proof",  # read
    "/anchor/verify-inclusion",  # read
}


def _fork_via(client: TestClient, route: str, statement: bytes) -> int:
    if route == "/transparency/register-statement":
        body = {"signed_statement_b64": base64.b64encode(statement).decode()}
        return client.post(route, json=body).status_code
    kind = "application/cose" if route == "/entries" else _CLL_CONTENT_TYPE
    return client.post(route, content=statement, headers={"Content-Type": kind}).status_code


_CHECKPOINT_ROUTES = ["/checkpoints", "/entries", "/transparency/register-statement"]


def _refusing_client(monkeypatch) -> TestClient:
    monkeypatch.setenv("CAPSULE_ANCHOR_ENTRIES_CHECKS", "refuse")
    return _checks_client(monkeypatch, "refuse")


def test_every_post_route_is_classified(monkeypatch):
    client = _refusing_client(monkeypatch)
    posts = {path for path, operations in client.app.openapi()["paths"].items() if "post" in operations}
    assert posts == _NO_CHECKPOINT_ROUTES | set(_CHECKPOINT_ROUTES)

    # The schema is what is read above, so no POST route may be left out of it.
    def routes(of):
        for route in of:
            included = getattr(route, "original_router", None)
            yield from routes(included.routes) if included is not None else (route,)

    hidden = [
        r.path
        for r in routes(client.app.routes)
        if "POST" in (getattr(r, "methods", None) or ()) and not r.include_in_schema
    ]
    assert hidden == []


@pytest.mark.parametrize("route", _CHECKPOINT_ROUTES)
@pytest.mark.parametrize("size", [1, 3, 4])
def test_a_fork_of_a_held_log_is_refused_on_every_checkpoint_route(monkeypatch, key, route, size):
    client = _refusing_client(monkeypatch)
    first = _checkpoint_cose(key, log_id="forked", mmr_size=3, subject="forked")
    assert _post_checkpoint(client, first)[0] == 200
    # Another history: below the held size, at it, and past it without extending it.
    fork = _checkpoint_cose(
        key, log_id="forked", mmr_size=size, subject="forked", new_peaks=_peaks_for("other-history")
    )
    before = get_service().log_size()
    assert _fork_via(client, route, fork) == 409
    assert get_service().log_size() == before


@pytest.mark.parametrize("route", ["/entries", "/transparency/register-statement"])
def test_the_held_checkpoint_itself_is_accepted_and_moves_nothing(monkeypatch, key, route):
    client = _refusing_client(monkeypatch)
    first = _checkpoint_cose(key, log_id="held", mmr_size=3, subject="held")
    assert _post_checkpoint(client, first)[0] == 200
    tip = get_service()._store.get_checkpoint_witness("held")
    assert _fork_via(client, route, first) in (200, 201)
    assert get_service()._store.get_checkpoint_witness("held") == tip


def test_entries_counts_a_fork_under_count(monkeypatch, key):
    monkeypatch.setenv("CAPSULE_ANCHOR_ENTRIES_CHECKS", "count")
    client = _checks_client(monkeypatch, "count")
    first = _checkpoint_cose(key, log_id="counted", mmr_size=3, subject="counted")
    assert _post_checkpoint(client, first)[0] == 200
    fork = _checkpoint_cose(key, log_id="counted", mmr_size=3, subject="counted", new_peaks=_peaks_for("x"))
    assert _post_entry(client, fork).status_code == 201
    assert _register_statement(client, fork).status_code == 200
    assert list(get_service().checkpoint_checks_tally.values()) == [1]
    assert get_service().register_checks_tally == {"continuity": 1}


@pytest.mark.parametrize("route", ["/entries", "/transparency/register-statement"])
def test_an_earlier_proved_checkpoint_fits_and_an_unproved_one_does_not(monkeypatch, key, route):
    client = _refusing_client(monkeypatch)
    earlier = _checkpoint_cose(key, log_id="history", mmr_size=1, subject="history")
    assert _post_checkpoint(client, earlier)[0] == 200
    service = get_service()
    tip = service._store.get_checkpoint_witness("history")
    # The tip moved on: what was proved at size 1 still fits.
    monkeypatch.setattr(service, "_bound_tip", lambda cp: {**tip, "mmr_size": 4, "mmr_root": "00" * 32})
    assert _fork_via(client, route, earlier) in (200, 201)
    # A record registered without a proof says nothing about the history.
    record = service._store.get_checkpoint_record("history", 1)
    monkeypatch.setattr(
        service._store, "get_checkpoint_record", lambda log_id, size: {**record, "continuity_grade": "registered"}
    )
    again = _checkpoint_cose(key, log_id="history", mmr_size=1, subject="history", issued_at="2026-08-27T00:00:00Z")
    assert _fork_via(client, route, again) == 409


def test_a_refusal_for_the_held_state_names_no_size_or_root(monkeypatch, key):
    client = _refusing_client(monkeypatch)
    first = _checkpoint_cose(key, log_id="quiet", mmr_size=3, subject="quiet")
    assert _post_checkpoint(client, first)[0] == 200
    root = get_service()._store.get_checkpoint_witness("quiet")["mmr_root"]
    fork = _checkpoint_cose(key, log_id="quiet", mmr_size=3, subject="quiet", new_peaks=_peaks_for("y"))
    refused = _register_statement(client, fork)
    assert refused.status_code == 409
    for body in (refused.content, _post_entry(client, fork).content):
        assert b"does not extend" in body and root.encode() not in body and b"size" not in body


def test_the_two_entries_switches_are_counted_apart(monkeypatch, key):
    monkeypatch.setenv("CAPSULE_ANCHOR_ENTRIES_CHECKS", "count")
    client = _checks_client(monkeypatch, "count")
    first = _checkpoint_cose(key, log_id="both", mmr_size=3, subject="both")
    assert _post_checkpoint(client, first)[0] == 200
    both = _checkpoint_cose(
        key, log_id="both", mmr_size=3, subject="both", new_peaks=_peaks_for("z"), issued_at="yesterday"
    )
    assert _post_entry(client, both).status_code == 201
    assert sorted(kind for _log, kind in get_service().checkpoint_checks_tally) == ["would-refuse", "would-refuse-held"]


@pytest.mark.parametrize("route", ["/entries", "/transparency/register-statement"])
def test_a_proved_extension_fits_and_moves_nothing(monkeypatch, key, route):
    client = _refusing_client(monkeypatch)
    log = _Log("grown")
    size_a = log.grow_leaves(1)
    first = log.checkpoint_cose(key, size=size_a, prev_size=0, issued_at="2026-08-26T00:00:00Z")
    assert _post_checkpoint(client, first)[0] == 200
    tip = get_service()._store.get_checkpoint_witness("grown")
    size_b = log.grow_leaves(1)
    proof = _proof_claim(log.proof(size_a, size_b))
    grown = log.checkpoint_cose(
        key, size=size_b, prev_size=size_a, issued_at="2026-08-26T00:01:00Z", consistency_proof=proof
    )
    assert _fork_via(client, route, grown) in (200, 201)
    assert get_service()._store.get_checkpoint_witness("grown") == tip
