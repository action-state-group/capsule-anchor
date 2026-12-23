# SPDX-License-Identifier: Apache-2.0
"""capsule-anchor#173: the empty log's first checkpoint, and any constant ``sub``.

draft-mih-scitt-checkpointed-local-log-03: the log identity is (``iss``, ``sub``)
with ``sub`` constant, sizes are complete MMR sizes (0 is one), and the empty
log's commitment is zero length. Each form this witness newly accepts, and each
refusal it keeps, is exercised here.
"""

from __future__ import annotations

import json

import cbor2
import pytest
from capsule_anchor.anchoring import router
from capsule_anchor.anchoring.checkpoint_cose import (
    MAX_SUB_BYTES,
    NotACheckpointError,
    log_key,
    parse_and_verify_checkpoint_cose,
)
from capsule_anchor.anchoring.checkpoint_json import parse_and_verify_checkpoint_json
from capsule_anchor.anchoring.service import (
    LOG_KEY_SEP,
    MAX_LOG_KEY_BYTES,
    AnchorerService,
    CheckpointPayloadError,
    parse_checkpoint_payload,
)
from capsule_anchor.anchoring.submitters import ACCUMULATOR_FOREIGN, ACCUMULATOR_NATIVE_MMR
from capsule_anchor.app import create_app
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from scitt_cose.cose_sign1 import sign_sign1
from scitt_cose.statement import CWT_ISS, CWT_SUB, HDR_CWT_CLAIMS

from .signed_read import signed_read_headers
from .test_checkpoint_continuity import _CLL_CONTENT_TYPE, _post_checkpoint, _receipt_protected_header
from .test_checkpoint_draft04_wire import _concat, _first, _stmt
from .test_checkpoint_json import _allowlist, _checkpoint
from .test_checkpoints_and_register_witness_host import _enroll, _pem, key  # noqa: F401 -- fixture

_ISS = "https://p.example"
_CONTINUITY = -65538


@pytest.fixture()
def client(monkeypatch) -> TestClient:
    monkeypatch.setattr(router, "_POST_LIMITER", router._SlidingWindowLimiter(max_calls=1000, window_s=60.0))
    app_client = TestClient(create_app())
    monkeypatch.setattr(router, "_SERVICE", AnchorerService(consistency_proof_policy="enforce"))
    return app_client


def _empty(**over) -> dict:
    return _first(0, commitment=b"", **over)


def _status(body: dict) -> int | None:
    value = _receipt_protected_header(body["receipt_b64"]).get(_CONTINUITY)
    return None if value is None else value[0]


def _read(client, key_, iss: str, sub: str, *, headers: bool = True):
    signed = signed_read_headers(key_, log_key(iss, sub)) if headers else {}
    return client.get(f"/checkpoints/{iss}", params={"sub": sub}, headers=signed)


# --- the empty log --------------------------------------------------------------


@pytest.mark.parametrize("sub", [_ISS, f"{_ISS}#0", f"{_ISS}/logs/1", "my-log"])
def test_an_empty_log_first_checkpoint_is_accepted_and_grows(client, key, sub):  # noqa: F811
    empty = _stmt(key, _empty(), sub=sub)
    status, first = _post_checkpoint(client, empty)
    assert status == 200, first
    assert first["continuity_grade"] == "first-seen" and _status(first) == 0
    read = _read(client, key, _ISS, sub).json()
    assert (read["mmr_size"], read["root"], read["prev_root"]) == (0, "00" * 32, "")

    # Signed again later: the same empty state, continuity checked.
    status, again = _post_checkpoint(client, _stmt(key, _empty(issued_at="2026-10-14T00:00:00Z"), sub=sub))
    assert status == 200, again
    assert again["continuity_grade"] == "continuity-witnessed" and _status(again) == 1
    # A byte-for-byte resubmission still gets the first receipt.
    status, resubmitted = _post_checkpoint(client, empty)
    assert status == 200 and resubmitted["receipt_b64"] == first["receipt_b64"]

    # Growth from the empty tip carries no proof, and is accepted under `enforce`.
    if sub == f"{_ISS}#0":
        sub_next = f"{_ISS}#4"
    else:
        sub_next = sub
    status, grown = _post_checkpoint(client, _stmt(key, _first(4), sub=sub_next))
    assert status == 200, grown
    assert grown["continuity_grade"] == "continuity-witnessed" and _status(grown) == 1
    assert _read(client, key, _ISS, sub).json()["mmr_size"] == 4

    # The tip moved: a later claim from size zero is refused.
    for claims in (_first(7), _empty(issued_at="2026-10-15T00:00:00Z")):
        next_sub = f"{_ISS}#{claims['log_size']}" if sub == f"{_ISS}#0" else sub
        status, body = _post_checkpoint(client, _stmt(key, claims, sub=next_sub))
        assert status == 409 and body["detail"]["last_accepted_mmr_size"] == 4, body


def test_an_empty_log_checkpoint_with_leaf_count_zero_is_accepted(client, key):  # noqa: F811
    status, body = _post_checkpoint(client, _stmt(key, _empty(leaf_count=0)))
    assert status == 200, body


@pytest.mark.parametrize(
    "claims,message",
    [
        (_empty(prev_commitment=b"x" * 32), "empty log"),
        (_empty(prev_commitment=None), "empty log"),
        ({k: v for k, v in _empty().items() if k != "prev_commitment"}, "empty log"),
        (_first(0, commitment=cbor2.dumps([])), "empty log"),
        (_empty(consistency_proof=cbor2.dumps([0, 0, [], []])), "empty log"),
        (_empty(leaf_count=1), "leaf_count"),
        (_empty(prev_size=1), "must not exceed log_size"),
        (_empty(prev_size=-1), "prev_size"),
        (_first(-1, commitment=b""), "log_size"),
        (_first(4, commitment=b""), "empty"),
    ],
)
def test_a_malformed_empty_log_checkpoint_is_refused(client, key, claims, message):  # noqa: F811
    status, body = _post_checkpoint(client, _stmt(key, claims))
    assert status == 400 and message in body["detail"], body


def test_an_empty_foreign_accumulator_is_refused(client, key):  # noqa: F811
    _enroll(client, log_id=_ISS, pubkey=key.public_key().public_bytes_raw(), accumulator=ACCUMULATOR_FOREIGN)
    status, body = _post_checkpoint(client, _stmt(key, _empty(), sub=_ISS))
    assert status == 400 and "foreign accumulator" in body["detail"], body


# --- any constant sub -----------------------------------------------------------


def test_log_key_keeps_the_older_forms():
    for sub in (_ISS, f"{_ISS}#7"):
        assert log_key(_ISS, sub) == _ISS
    assert log_key(_ISS, f"{_ISS}/logs/3") == f"{_ISS}/logs/3"
    for sub in ("my-log", f"{_ISS}/logs/x", "https://other.example/logs/1", f"{_ISS}#"):
        assert log_key(_ISS, sub) == f"{_ISS}{LOG_KEY_SEP}{sub}"


def test_a_log_is_the_pair_of_iss_and_sub(client, key):  # noqa: F811
    """Two issuers sharing one ``sub`` and two ``sub``s under one issuer are four
    logs: each has its own tip, dedup and read-back."""
    pairs = [(iss, sub) for iss in ("issuer-a", "issuer-b") for sub in ("shared", "second")]
    for iss, sub in pairs:
        status, body = _post_checkpoint(client, _stmt(key, _first(4), iss=iss, sub=sub))
        assert status == 200 and body["continuity_grade"] == "first-seen", (iss, sub, body)
    # Growing one moves only its own tip.
    legacy_proofless = _first(7, prev_size=4, prev_commitment=_concat("c", 4))
    status, body = _post_checkpoint(client, _stmt(key, legacy_proofless, iss="issuer-a", sub="shared"))
    assert status == 400 and "consistency_proof" in body["detail"], body
    status, body = _post_checkpoint(client, _stmt(key, _empty(), iss="issuer-a", sub="third"))
    assert status == 200 and body["continuity_grade"] == "first-seen", body
    status, body = _post_checkpoint(client, _stmt(key, _first(7), iss="issuer-a", sub="third"))
    assert status == 200, body
    assert _read(client, key, "issuer-a", "third").json()["mmr_size"] == 7
    for iss, sub in pairs:
        read = _read(client, key, iss, sub).json()
        assert read["log_id"] == f"{iss}{LOG_KEY_SEP}{sub}"
        assert (read["mmr_size"], read["equivocations"]) == (4, []), (iss, sub)
    assert client.get("/checkpoints/issuer-a").status_code == 404


def test_a_fork_shows_only_on_its_own_log(client, key, monkeypatch):  # noqa: F811
    monkeypatch.setattr(router, "_SERVICE", AnchorerService(consistency_proof_policy="warn"))  # `warn`: a second first checkpoint registers
    for sub in ("one", "two"):
        peaks = cbor2.dumps([bytes(32 * [1])], canonical=True)
        claims = _first(1, commitment=peaks)
        assert _post_checkpoint(client, _stmt(key, claims, sub=sub, content_type=_CLL_CONTENT_TYPE))[0] == 200
    forked = _first(1, commitment=cbor2.dumps([bytes(32 * [2])], canonical=True))
    status, body = _post_checkpoint(client, _stmt(key, forked, sub="one"))
    assert status == 200, body
    assert len(_read(client, key, _ISS, "one", headers=False).json()["equivocations"]) == 1
    assert _read(client, key, _ISS, "two", headers=False).json()["equivocations"] == []


def test_the_sub_read_is_gated_like_every_read(client, key):  # noqa: F811
    assert _post_checkpoint(client, _stmt(key, _first(4), sub="my-log"))[0] == 200
    unsigned = _read(client, key, _ISS, "my-log", headers=False)
    assert unsigned.status_code == 200
    assert unsigned.json() == {"log_id": f"{_ISS}{LOG_KEY_SEP}my-log", "equivocations": []}
    other = Ed25519PrivateKey.generate()
    assert _read(client, other, _ISS, "my-log").status_code == 403
    # A read signed over the issuer alone is not a read of the (iss, sub) log.
    refused = client.get(f"/checkpoints/{_ISS}", params={"sub": "my-log"}, headers=signed_read_headers(key, _ISS))
    assert refused.status_code == 403
    assert "root" not in refused.json()
    # The older forms resolve through ``sub`` too.
    assert _post_checkpoint(client, _stmt(key, _first(4), sub=_ISS))[0] == 200
    assert _read(client, key, _ISS, _ISS).json()["log_id"] == _ISS


def test_an_enrolled_issuers_sub_log_is_read_across_a_pin_rotation(client, key, monkeypatch):  # noqa: F811
    monkeypatch.setattr(router, "_SERVICE", AnchorerService(consistency_proof_policy="warn"))  # `warn`
    new = Ed25519PrivateKey.generate()
    _enroll(client, log_id=_ISS, pubkey=key.public_key().public_bytes_raw(), accumulator=ACCUMULATOR_NATIVE_MMR)
    array = lambda seed, n: cbor2.dumps([bytes(32 * [seed + i]) for i in range(n)], canonical=True)  # noqa: E731
    status, body = _post_checkpoint(client, _stmt(key, _first(4, commitment=array(1, 2)), sub="my-log"))
    assert status == 200 and body["grade"] is not None, body
    _enroll(client, log_id=_ISS, pubkey=new.public_key().public_bytes_raw(), accumulator=ACCUMULATOR_NATIVE_MMR)
    # A proofless (older form) checkpoint is only `registered`: the tip keeps the retired key.
    later = _first(7, commitment=array(5, 1), prev_size=4, prev_commitment=array(1, 2))
    status, body = _post_checkpoint(client, _stmt(new, later, sub="my-log"))
    assert status == 200 and body["continuity_grade"] == "registered", body
    read = _read(client, new, _ISS, "my-log").json()
    assert (read["mmr_size"], [u["mmr_size"] for u in read["unproven"]]) == (4, [7])
    assert _read(client, key, _ISS, "my-log").status_code == 403


def test_a_no_growth_checkpoint_after_a_pin_rotation_reads_under_the_new_key(client, key):  # noqa: F811
    new = Ed25519PrivateKey.generate()
    peaks = cbor2.dumps([bytes(32 * [1])], canonical=True)
    _enroll(client, log_id=_ISS, pubkey=key.public_key().public_bytes_raw(), accumulator=ACCUMULATOR_NATIVE_MMR)
    assert _post_checkpoint(client, _stmt(key, _first(1, commitment=peaks), sub="my-log"))[0] == 200
    _enroll(client, log_id=_ISS, pubkey=new.public_key().public_bytes_raw(), accumulator=ACCUMULATOR_NATIVE_MMR)
    same = _first(1, commitment=peaks, prev_size=1, prev_commitment=peaks, issued_at="2026-10-13T01:00:00Z")
    status, body = _post_checkpoint(client, _stmt(new, same, sub="my-log"))
    assert status == 200 and body["continuity_grade"] == "continuity-witnessed", body
    assert _read(client, new, _ISS, "my-log").status_code == 200
    assert _read(client, key, _ISS, "my-log").status_code == 403


@pytest.mark.parametrize(
    "iss,sub,message",
    [
        (_ISS, "", "subject"),
        (_ISS, f"{_ISS}#7", "pre-02 form"),
        (_ISS, "a\nb", "control characters"),
        (_ISS, f"a{LOG_KEY_SEP}b", "control characters"),
        ("iss\twith-tab", "my-log", "control characters"),
        (f"a{LOG_KEY_SEP}b", f"a{LOG_KEY_SEP}b", "U+001F"),
        (_ISS, "x" * (MAX_SUB_BYTES + 1), "longer than"),
        (_ISS, "é" * (MAX_SUB_BYTES // 2 + 1), "longer than"),
    ],
)
def test_a_kept_subject_refusal(client, key, iss, sub, message):  # noqa: F811
    status, body = _post_checkpoint(client, _stmt(key, _first(4), iss=iss, sub=sub))
    assert status == 400 and message in body["detail"], body


def test_a_sub_of_the_longest_length_is_accepted(client, key):  # noqa: F811
    status, body = _post_checkpoint(client, _stmt(key, _first(4), sub="x" * MAX_SUB_BYTES))
    assert status == 200, body


@pytest.mark.parametrize(
    "claims_map",
    [
        {CWT_ISS: _ISS.encode(), CWT_SUB: "my-log"},
        {CWT_ISS: _ISS, CWT_SUB: b"my-log"},
        {CWT_ISS: _ISS},
    ],
)
def test_a_new_form_needs_text_iss_and_sub(key, claims_map):  # noqa: F811
    cose = sign_sign1(
        cbor2.dumps(_first(4), canonical=True),
        alg="EdDSA",
        private_key_pem=_pem(key),
        protected={HDR_CWT_CLAIMS: claims_map, 4: key.public_key().public_bytes_raw()},
        unprotected={},
    )
    with pytest.raises(NotACheckpointError, match="subject"):
        parse_and_verify_checkpoint_cose(cose)


def test_the_mmr_checkpoint_statement_path_cannot_write_a_sub_log_key():
    payload = (
        b'{"artifact_type":"mmr-checkpoint","log_id":"a\\u001fb","key_id":"k","mmr_root":"'
        + b"0" * 64
        + b'","mmr_size":4,"prev_size":0,"timestamp":"t"}'
    )
    with pytest.raises(CheckpointPayloadError, match="U\\+001F"):
        parse_checkpoint_payload(payload)


@pytest.mark.parametrize(
    "prev_size,prev_root,extends",
    [(0, "", True), (0, "00" * 32, True), (0, "ab" * 32, False), (4, "", False)],
)
def test_only_the_empty_root_extends_the_empty_log(prev_size, prev_root, extends):
    state = {"mmr_size": 0, "mmr_root": "00" * 32}
    assert AnchorerService._extends({"prev_size": prev_size, "prev_root": prev_root}, state) is extends


def test_a_sub_log_key_is_bounded_as_a_whole(client, key):  # noqa: F811
    iss = "i" * (MAX_LOG_KEY_BYTES - 10)
    status, body = _post_checkpoint(client, _stmt(key, _first(4), iss=iss, sub="s" * 9))
    assert status == 200, body
    status, body = _post_checkpoint(client, _stmt(key, _first(4), iss=iss, sub="s" * 10))
    assert status == 400 and str(MAX_LOG_KEY_BYTES) in body["detail"], body


# --- the forms that are not the CLL wire form keep refusing size 0 --------------


def test_the_json_wire_form_refuses_an_empty_log():
    key_ = Ed25519PrivateKey.generate()
    allowlist = _allowlist(log_id="log-A", pubkey_hex=key_.public_key().public_bytes_raw().hex())
    body = json.dumps(_checkpoint(key_, log_id="log-A", mmr_size=0)).encode()
    with pytest.raises(NotACheckpointError, match="mmr_size must be a positive integer"):
        parse_and_verify_checkpoint_json(body, allowlist=allowlist)


def test_the_mmr_checkpoint_statement_refuses_an_empty_log():
    payload = {
        "artifact_type": "mmr-checkpoint",
        "log_id": "log-A",
        "key_id": "k",
        "mmr_root": "0" * 64,
        "mmr_size": 0,
        "prev_size": 0,
        "timestamp": "2026-10-13T00:00:00Z",
    }
    with pytest.raises(CheckpointPayloadError, match="mmr_size must be a positive integer"):
        parse_checkpoint_payload(json.dumps(payload).encode())
