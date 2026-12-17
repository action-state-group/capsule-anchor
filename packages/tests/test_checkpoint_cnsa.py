"""capsule-anchor#164: the witness accepts the CNSA 2.0 checkpoint profile of CLL -05.

ML-DSA-87, a 48-byte SHA-384 COSE Key Thumbprint ``kid``, and an MMR_SHA384 log (48-byte
peaks, SHA-384 fold and consistency proof). A log has one hash: a checkpoint that mixes the two
is refused.

``vectors/cll-03-signature-vectors.json`` and ``vectors/mmr-sha384-vectors.json`` are byte
copies of the CLL files at checkpointed-local-log d8ecc1cb3 (their ``SHA256SUMS`` match). The
MMR here is built by this file and has to reproduce the vector log and its proofs byte for byte
before any test relies on it.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import cbor2
import pytest
from capsule_anchor.signing_key import load_mldsa_receipt_keys
from capsule_anchor.anchoring import router
from capsule_anchor.anchoring.checkpoint_cose import (
    _decode_wire_proof,
    parse_and_verify_checkpoint_cose,
)
from capsule_anchor.anchoring.checkpoint_keys import KEY_HEADER, ml_dsa_thumbprint
from capsule_anchor.anchoring.router import configure_submitters
from capsule_anchor.anchoring.service import (
    AnchorerService,
    CheckpointSignatureError,
    NotACheckpointError,
    _is_raw_key_hex,
)
from capsule_anchor.anchoring.submitters import SubmitterAllowlist
from capsule_anchor.app import create_app
from cll.checkpoint.core import height_at, peaks
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from fastapi.testclient import TestClient
from scitt_cose.statement import build_signed_statement

from .signed_read import signed_read_headers

_VECTORS = Path(__file__).parent / "vectors"
SIG = json.loads((_VECTORS / "cll-03-signature-vectors.json").read_text())
MMR = json.loads((_VECTORS / "mmr-sha384-vectors.json").read_text())
CASES = {c["id"]: c for c in SIG["cases"]}
_CONTENT_TYPE = "application/cll-checkpoint+cbor"


# -- an MMR_SHA384 log, built here ---------------------------------------------------------


def _h(data: bytes) -> bytes:
    return hashlib.sha384(data).digest()


class Mmr384:
    """The nodes of an MMR whose node value is SHA-384(be64(pos + 1) || left || right)."""

    def __init__(self, leaf_values: list[bytes]):
        self.nodes: list[bytes] = []
        for leaf in leaf_values:
            self.nodes.append(leaf)
            height = 0
            while height_at(len(self.nodes)) == height + 1:
                pos = len(self.nodes)
                left = self.nodes[pos - 2 ** (height + 1)]
                self.nodes.append(_h((pos + 1).to_bytes(8, "big") + left + self.nodes[-1]))
                height += 1

    def peaks(self, size: int) -> list[bytes]:
        return [self.nodes[p] for p in peaks(size)]

    def _siblings(self, root: int, target: int) -> list[bytes]:
        top_down, cur, height = [], root, height_at(root)
        while height > 0 and cur != target:
            left, right = cur - 2**height, cur - 1
            if target <= left:
                top_down.append(self.nodes[right])
                cur = left
            else:
                top_down.append(self.nodes[left])
                cur = right
            height -= 1
        return top_down[::-1]

    def proof(self, size_a: int, size_b: int) -> bytes:
        """The CLL -04 ``consistency_proof`` bstr: [size_a, size_b, paths, right peaks]."""
        old_pos, new_pos = peaks(size_a), peaks(size_b)
        paths = []
        for p in old_pos:
            root = next(q for q in new_pos if q - (2 ** (height_at(q) + 1) - 1) < p <= q)
            paths.append(self._siblings(root, p))
        first_right = next(i for i, q in enumerate(new_pos) if q >= old_pos[-1]) + 1
        return cbor2.dumps([size_a, size_b, paths, self.peaks(size_b)[first_right:]], canonical=True)


VECTOR_MMR = Mmr384([bytes.fromhex(leaf["leaf_value"]) for leaf in MMR["log"]["leaves"]])


def test_the_builder_reproduces_the_vector_log_and_every_vector_proof():
    assert [n.hex() for n in VECTOR_MMR.nodes] == MMR["log"]["nodes"]
    assert [p.hex() for p in VECTOR_MMR.peaks(39)] == MMR["log"]["accumulator"]
    for vector in MMR["log"]["consistency"]:
        size_a = vector["tree_size_1"]
        assert VECTOR_MMR.proof(size_a, 39).hex() == vector["consistency_proof_content"], size_a


# -- the CLL vectors ------------------------------------------------------------------------


def _wire_proof(raw_hex: str, old: list[str], new: list[str], size_a: int, size_b: int):
    return _decode_wire_proof(
        bytes.fromhex(raw_hex),
        prev_size=size_a,
        mmr_size=size_b,
        old_peaks=[bytes.fromhex(p) for p in old],
        new_peaks=[bytes.fromhex(p) for p in new],
        hash_name="sha384",
    )


@pytest.mark.parametrize("vector", MMR["log"]["consistency"], ids=lambda v: str(v["tree_size_1"]))
def test_every_sha384_consistency_vector_verifies(vector):
    proof = _wire_proof(
        vector["consistency_proof_content"],
        vector["accumulator_1"],
        MMR["log"]["accumulator"],
        vector["tree_size_1"],
        vector["tree_size_2"],
    )
    assert proof.size_a == vector["tree_size_1"]


@pytest.mark.parametrize(
    "negative", [n for n in MMR["negatives"] if n["kind"] == "consistency"], ids=lambda n: n["id"]
)
def test_every_sha384_consistency_negative_is_refused(negative):
    with pytest.raises(NotACheckpointError):
        _wire_proof(
            negative["consistency_proof_content"],
            negative["accumulator_1"],
            negative["trusted_accumulator_2"],
            negative["tree_size_1"],
            negative["tree_size_2"],
        )


# The ML-DSA-87 Receipt key a CNSA 2.0 checkpoint is always receipted under (capsule-anchor#201).
_RECEIPT_KEYS = load_mldsa_receipt_keys({"CAPSULE_ANCHOR_RECEIPT_MLDSA87_KEY": "07" * 32})


@pytest.fixture()
def client(monkeypatch):
    monkeypatch.setenv("CAPSULE_ANCHOR_REQUIRE_CONSISTENCY_PROOF", "enforce")
    # A CNSA 2.0 checkpoint is always receipted under ML-DSA-87 (capsule-anchor#201).
    monkeypatch.setenv("CAPSULE_ANCHOR_RECEIPT_MLDSA87_KEY", "07" * 32)
    monkeypatch.setattr(
        router, "_POST_LIMITER", router._SlidingWindowLimiter(max_calls=1000, window_s=60.0)
    )
    yield TestClient(create_app())
    configure_submitters(SubmitterAllowlist.from_list([]))


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _key_header(public_key: bytes) -> dict[str, str]:
    return {KEY_HEADER: _b64url(public_key)}


def _post(client, statement: bytes, public_key: bytes | None):
    resp = client.post(
        "/checkpoints", content=statement, headers={} if public_key is None else _key_header(public_key)
    )
    return resp.status_code, resp.json()


def test_the_witness_accepts_the_cnsa2_vector_checkpoints_in_order(client):
    pub = bytes.fromhex(CASES["cnsa2-ml-dsa-87-cp1"]["key"]["pub"])
    cp1, cp2 = (bytes.fromhex(CASES[f"cnsa2-ml-dsa-87-{n}"]["cose_hex"]) for n in ("cp1", "cp2"))
    status, body = _post(client, cp1, pub)
    assert (status, body["continuity_grade"]) == (200, "first-seen"), body
    status, body = _post(client, cp2, pub)
    assert (status, body["continuity_grade"]) == (200, "continuity-witnessed"), body


# What the witness answers to each CLL failure vector. It infers the profile from the kid, so
# two vectors that differ only in the profile label they are checked under carry the same bytes
# and get the same answer; the label-only check is a verifier configuration the witness has none of.
_REFUSED = [
    "fail-cnsa2-sha256-log",  # 48-byte kid, 32-byte peaks: mixed
    "fail-default-sha384-log",  # 32-byte kid, 48-byte peaks: mixed
    "fail-cnsa2-mixed-hashes",
    "fail-cnsa2-kid-sha256",  # SHA-256 kid over an MMR_SHA384 log
    "fail-default-kid-sha384",  # SHA-384 kid over an MMR_SHA256 log
    "fail-cnsa2-ml-dsa-65",  # a 48-byte kid is for ML-DSA-87 only
    "fail-cnsa2-ed25519",  # Ed25519 over 48-byte peaks
]


@pytest.mark.parametrize("case_id", _REFUSED)
def test_every_cnsa2_failure_vector_is_refused(case_id):
    case = CASES[case_id]
    with pytest.raises((NotACheckpointError, CheckpointSignatureError)):
        parse_and_verify_checkpoint_cose(
            bytes.fromhex(case["cose_hex"]), submitted_key=bytes.fromhex(case["key"]["pub"])
        )


def test_the_vector_pairs_with_one_encoding_get_one_answer():
    by_bytes: dict[str, list[str]] = {}
    for case_id in _REFUSED:
        by_bytes.setdefault(CASES[case_id]["cose_hex"], []).append(case_id)
    assert any(len(ids) > 1 for ids in by_bytes.values())  # the premise of the comment above


# -- statements signed here -----------------------------------------------------------------


def _signer(seed: int = 7) -> mldsa.MLDSA87PrivateKey:
    return mldsa.MLDSA87PrivateKey.from_seed_bytes(bytes([seed]) * 32)


def _public(key) -> bytes:
    return key.public_key().public_bytes_raw()


def _statement(
    key,
    *,
    log_id: str,
    size: int,
    new_peaks: list[bytes],
    prev_size: int = 0,
    prev_peaks: list[bytes] | None = None,
    proof: bytes | None = None,
    hash_name: str = "sha384",
    commitment: bytes | None = None,
    issued_at: str = "2026-12-16T00:00:00Z",
) -> bytes:
    claims = {
        "kind": "cll-checkpoint",
        "log_size": size,
        "commitment": b"".join(new_peaks) if commitment is None else commitment,
        "prev_size": prev_size,
        "prev_commitment": b"".join(prev_peaks) if prev_peaks else b"",
        "issued_at": issued_at,
    }
    if proof is not None:
        claims["consistency_proof"] = proof
    return build_signed_statement(
        cbor2.dumps(claims, canonical=True),
        alg="ML-DSA-87",
        private_key_pem=key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()),
        issuer=log_id,
        subject=log_id,
        content_type=_CONTENT_TYPE,
        kid=ml_dsa_thumbprint(-50, _public(key), hash_name),
    )


def _sha384_pair(key, log_id: str):
    first = _statement(key, log_id=log_id, size=11, new_peaks=VECTOR_MMR.peaks(11))
    second = _statement(
        key,
        log_id=log_id,
        size=39,
        new_peaks=VECTOR_MMR.peaks(39),
        prev_size=11,
        prev_peaks=VECTOR_MMR.peaks(11),
        proof=VECTOR_MMR.proof(11, 39),
    )
    return first, second


def _sha256_first(key, log_id: str) -> bytes:
    """A first checkpoint of an MMR_SHA256 log under the default profile with this key."""
    return _statement(
        key,
        log_id=log_id,
        size=1,
        new_peaks=[hashlib.sha256(b"leaf").digest()],
        hash_name="sha256",
    )


def _fold384(peaks_: list[bytes]) -> str:
    hashes = list(peaks_)
    while len(hashes) > 1:
        right, left = hashes.pop(), hashes.pop()
        hashes.append(hashlib.sha384(right + left).digest())
    return hashes[0].hex()


def test_a_signed_cnsa2_chain_is_accepted_and_its_digest_follows_the_published_rules(client):
    key, public = _signer(), _public(_signer())
    first, second = _sha384_pair(key, "cnsa-chain")
    assert _post(client, first, public)[0] == 200
    status, body = _post(client, second, public)
    assert (status, body["continuity_grade"]) == (200, "continuity-witnessed"), body
    # The registration digest recomputed from the published rules: the fold is SHA-384 and
    # root and prev_root are 96 hex characters.
    record = {
        "v": 1,
        "kind": "mmr_checkpoint",
        "log_id": "cnsa-chain",
        "mmr_size": 39,
        "root": _fold384(VECTOR_MMR.peaks(39)),
        "prev_size": 11,
        "prev_root": _fold384(VECTOR_MMR.peaks(11)),
        "key_id": ml_dsa_thumbprint(-50, public, "sha384").hex(),
        "timestamp": "2026-12-16T00:00:00Z",
    }
    assert len(record["root"]) == len(record["prev_root"]) == 96
    digest = hashlib.sha256(json.dumps(record, sort_keys=True, separators=(",", ":")).encode())
    assert body["entry_hash"] == hashlib.sha256(digest.digest()).hexdigest()


def test_a_tampered_proof_is_refused_by_the_proof_not_the_signature_and_leaves_the_tip(tmp_path):
    key, public = _signer(), _public(_signer())
    first, _ = _sha384_pair(key, "cnsa-tamper")
    service = AnchorerService(db_path=str(tmp_path / "ct.db"), mldsa_receipt_keys=_RECEIPT_KEYS)
    service.witness_checkpoint(parse_and_verify_checkpoint_cose(first, submitted_key=public))
    content = cbor2.loads(VECTOR_MMR.proof(11, 39))
    content[2][0][0] = bytes([content[2][0][0][0] ^ 1]) + content[2][0][0][1:]
    tampered = _statement(  # re-signed: the signature is valid, only the proof is wrong
        key,
        log_id="cnsa-tamper",
        size=39,
        new_peaks=VECTOR_MMR.peaks(39),
        prev_size=11,
        prev_peaks=VECTOR_MMR.peaks(11),
        proof=cbor2.dumps(content, canonical=True),
    )
    with pytest.raises(NotACheckpointError, match="consistency_proof"):
        parse_and_verify_checkpoint_cose(tampered, submitted_key=public)
    assert service._store.get_checkpoint_witness("cnsa-tamper")["mmr_size"] == 11


def test_a_cnsa2_log_has_only_the_concatenated_form_and_a_strict_proof(client):
    key, public = _signer(), _public(_signer())
    log = "cnsa-form"
    peaks11, peaks39 = VECTOR_MMR.peaks(11), VECTOR_MMR.peaks(39)
    cases = {
        "cbor array commitment": _statement(
            key, log_id=log, size=11, new_peaks=peaks11, commitment=cbor2.dumps(peaks11, canonical=True)
        ),
        "growth without a proof": _statement(
            key, log_id=log, size=39, new_peaks=peaks39, prev_size=11, prev_peaks=peaks11
        ),
        "32-byte proof hashes": _statement(
            key,
            log_id=log,
            size=39,
            new_peaks=peaks39,
            prev_size=11,
            prev_peaks=peaks11,
            proof=cbor2.dumps([11, 39, [[bytes(32)] for _ in peaks11], []], canonical=True),
        ),
        "short commitment": _statement(
            key, log_id=log, size=11, new_peaks=peaks11, commitment=b"".join(peaks11)[:-1]
        ),
    }
    for name, statement in cases.items():
        status, body = _post(client, statement, public)
        assert status == 400, (name, body)
    assert client.get(f"/checkpoints/{log}").status_code == 404


@pytest.fixture()
def client_without_proof_policy(monkeypatch):
    """An app whose proof policy is off (read at construction), so only the width check can
    refuse a hash change: nothing here is refused for a missing proof."""
    monkeypatch.setenv("CAPSULE_ANCHOR_REQUIRE_CONSISTENCY_PROOF", "off")
    # A CNSA 2.0 checkpoint is always receipted under ML-DSA-87 (capsule-anchor#201).
    monkeypatch.setenv("CAPSULE_ANCHOR_RECEIPT_MLDSA87_KEY", "07" * 32)
    monkeypatch.setattr(
        router, "_POST_LIMITER", router._SlidingWindowLimiter(max_calls=1000, window_s=60.0)
    )
    yield TestClient(create_app())
    configure_submitters(SubmitterAllowlist.from_list([]))


@pytest.mark.parametrize("empty_start", [False, True], ids=["nonempty", "empty-log"])
@pytest.mark.parametrize("first_hash", ["sha256", "sha384"])
def test_an_enrolled_log_cannot_change_its_hash_in_either_direction(
    client_without_proof_policy, first_hash, empty_start
):
    """Both orders, from a log with entries and from the empty log (whose zero-length prev_root
    the continuity check lets through). The second statement restarts from prev_size 0."""
    client = client_without_proof_policy
    key, public = _signer(), _public(_signer())
    log = f"switch-{first_hash}-{'empty' if empty_start else 'full'}"
    configure_submitters(
        SubmitterAllowlist.from_list(
            [{"log_id": log, "pubkey_hex": public.hex(), "accumulator": "native_mmr", "alg": "ML-DSA-87"}]
        )
    )
    leaf = hashlib.sha256(b"leaf").digest()
    statements = {
        ("sha384", False): _statement(key, log_id=log, size=11, new_peaks=VECTOR_MMR.peaks(11)),
        ("sha384", True): _statement(key, log_id=log, size=0, new_peaks=[]),
        ("sha256", False): _statement(key, log_id=log, size=1, new_peaks=[leaf], hash_name="sha256"),
        ("sha256", True): _statement(key, log_id=log, size=0, new_peaks=[], hash_name="sha256"),
    }
    other_hash = "sha384" if first_hash == "sha256" else "sha256"
    first = statements[(first_hash, empty_start)]
    other = statements[(other_hash, False)]
    assert _post(client, first, None)[0] == 200
    status, body = _post(client, other, None)
    assert status == 409, body
    assert "hash" in json.dumps(body), body


def test_an_unenrolled_log_that_changes_hash_changes_kid_and_is_refused_by_key_binding(client):
    key, public = _signer(), _public(_signer())
    assert _post(client, _sha256_first(key, "unenrolled-switch"), public)[0] == 200
    status, body = _post(
        client,
        _statement(key, log_id="unenrolled-switch", size=11, new_peaks=VECTOR_MMR.peaks(11)),
        public,
    )
    assert (status, body["detail"]["code"]) == (403, "log_key_mismatch")


def test_a_96_hex_key_id_binds_only_with_the_cnsa2_key_alg():
    assert _is_raw_key_hex("ab" * 48, -50)
    assert not _is_raw_key_hex("ab" * 48, None)
    assert not _is_raw_key_hex("ab" * 48, -49)
    assert not _is_raw_key_hex("zz" * 48, -50)
    assert _is_raw_key_hex("ab" * 32)


def test_a_legacy_96_hex_label_without_key_alg_does_not_own_the_log(tmp_path):
    key, public = _signer(), _public(_signer())
    service = AnchorerService(db_path=str(tmp_path / "ct.db"), mldsa_receipt_keys=_RECEIPT_KEYS)
    service._store.put_checkpoint_witness(
        "legacy", mmr_size=4, mmr_root="0" * 64, key_id="ab" * 48, timestamp="2026-12-16T00:00:00Z"
    )
    assert service.checkpoint_owner_key("legacy") is None
    first, _ = _sha384_pair(key, "legacy")
    cp = parse_and_verify_checkpoint_cose(first, submitted_key=public)
    assert service._bound_tip(cp) is None


def test_the_binding_and_a_signed_read_follow_the_sha384_thumbprint(client):
    key, public = _signer(), _public(_signer())
    log = "cnsa-read"
    first, _ = _sha384_pair(key, log)
    assert _post(client, first, public)[0] == 200
    other = _signer(9)
    status, body = _post(
        client, _statement(other, log_id=log, size=11, new_peaks=VECTOR_MMR.peaks(11)), _public(other)
    )
    assert (status, body["detail"]["code"]) == (403, "log_key_mismatch")
    signed = signed_read_headers(key, log)
    ok = client.get(f"/checkpoints/{log}", headers={**signed, **_key_header(public)})
    assert ok.status_code == 200 and len(ok.json()["key_id"]) == 96, ok.text
    wrong = client.get(
        f"/checkpoints/{log}",
        headers={**signed_read_headers(other, log), **_key_header(_public(other))},
    )
    assert wrong.status_code == 403
    assert client.get(f"/checkpoints/{log}", headers=signed).status_code == 403


def test_the_binding_survives_a_reopened_store(tmp_path):
    key, public = _signer(), _public(_signer())
    first, _ = _sha384_pair(key, "cnsa-reopen")
    path = str(tmp_path / "ct.db")
    AnchorerService(db_path=path, mldsa_receipt_keys=_RECEIPT_KEYS).witness_checkpoint(
        parse_and_verify_checkpoint_cose(first, submitted_key=public)
    )
    owner = AnchorerService(db_path=path, mldsa_receipt_keys=_RECEIPT_KEYS).checkpoint_owner_key("cnsa-reopen")
    assert owner == (ml_dsa_thumbprint(-50, public, "sha384").hex(), -50)


@pytest.mark.parametrize("claim", ["iss", "sub"])
def test_a_cnsa2_checkpoint_needs_text_string_iss_and_sub(client, claim):
    key, public = _signer(), _public(_signer())
    claims = {
        "kind": "cll-checkpoint",
        "log_size": 11,
        "commitment": b"".join(VECTOR_MMR.peaks(11)),
        "prev_size": 0,
        "prev_commitment": b"",
        "issued_at": "2026-12-16T00:00:00Z",
    }
    names = {"iss": "text-claims", "sub": "text-claims"}
    names[claim] = names[claim].encode()
    statement = build_signed_statement(
        cbor2.dumps(claims, canonical=True),
        alg="ML-DSA-87",
        private_key_pem=key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()),
        issuer=names["iss"],
        subject=names["sub"],
        content_type=_CONTENT_TYPE,
        kid=ml_dsa_thumbprint(-50, public, "sha384"),
    )
    status, body = _post(client, statement, public)
    assert status == 400 and "text strings" in json.dumps(body), body
