"""An outside verifier checks a signed tree head from the published rule and key alone (capsule-anchor#155).

``testdata/sth-golden.json`` holds one ``GET /anchor/sth`` response from the hosted witness and the
public key that signed it; ``docs/verify-sth.md`` states the bytes the signature covers. The same
independent reconstruction the receipt verifier uses (``_verified_sth``, which reads only the
published ``signed_tree_heads`` rule and the JSON response) checks both the golden and a fresh head
from this service.
"""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest
from capsule_anchor.app import create_app
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from fastapi.testclient import TestClient

from tests.test_registration_policy_verifier import _register, _statement, _verified_sth

_ROOT = Path(__file__).resolve().parents[2]
_GOLDEN = json.loads((_ROOT / "testdata" / "sth-golden.json").read_text())
_DOC = (_ROOT / "docs" / "verify-sth.md").read_text()


def _doc_verify_sth():
    """``verify_sth`` exactly as docs/verify-sth.md prints it: its first ``python`` block."""
    code = _DOC.split("```python\n", 1)[1].split("```", 1)[0]
    namespace: dict = {}
    exec(compile(code, "docs/verify-sth.md", "exec"), namespace)  # noqa: S102 - our own committed doc
    return namespace["verify_sth"]


def _b64url(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _key_for(did: dict, key_id: str) -> Ed25519PublicKey:
    """The DID document's verification method whose id ends in ``#<key_id>``, as the doc says."""
    (method,) = [m for m in did["verificationMethod"] if m["id"].endswith("#" + key_id)]
    jwk = method["publicKeyJwk"]
    assert (jwk["kty"], jwk["crv"]) == ("OKP", "Ed25519")
    raw = _b64url(jwk["x"])
    assert hashlib.sha256(raw).hexdigest()[:16] == key_id
    return Ed25519PublicKey.from_public_bytes(raw)


class _Recorded:
    """Serves the golden response where the verifier fetches ``GET /anchor/sth``."""

    def __init__(self, body: dict) -> None:
        self._body = body

    def get(self, path: str):
        assert path == "/anchor/sth"
        body = self._body

        class _Resp:
            def json(self) -> dict:
                return body

        return _Resp()


@pytest.fixture()
def client(monkeypatch):
    monkeypatch.setenv("CAPSULE_ANCHOR_PUBLIC_HOST", "verifier-test.example")
    return TestClient(create_app())


@pytest.fixture()
def policy(client) -> dict:
    return client.get("/transparency/registration-policy").json()


def _golden_key() -> Ed25519PublicKey:
    key = _GOLDEN["public_key"]
    pub = _key_for({"verificationMethod": [key["verification_method"]]}, _GOLDEN["sth"]["signature"]["key_id"])
    assert pub.public_bytes_raw().hex() == key["raw_hex"]
    return pub


def test_the_golden_head_verifies_from_the_published_rule(policy):
    raw = _verified_sth(_Recorded(_GOLDEN["sth"]), policy, _golden_key())
    assert raw == _GOLDEN["sth"]


def test_a_fresh_head_verifies_from_the_published_rule_and_did_document(client, policy):
    _register(client, _statement(Ed25519PrivateKey.generate(), b'{"n":0}'))
    head = client.get("/anchor/sth").json()
    pub = _key_for(client.get("/.well-known/did.json").json(), head["signature"]["key_id"])
    _verified_sth(client, policy, pub)


def test_the_golden_signing_input_is_the_documented_bytes():
    sth = _GOLDEN["sth"]
    rebuilt = json.dumps(
        {"root_hash": sth["root_hash"], "timestamp": sth["timestamp"][:-1] + "+00:00", "tree_size": sth["tree_size"]},
        sort_keys=True,
        separators=(",", ":"),
    )
    assert rebuilt == _GOLDEN["signing_input"]
    # The doc's worked example is the golden's: the response a reader copies, and the signed bytes.
    blocks = [b.split("\n", 1) for b in _DOC.split("```")[1::2]]
    (response,) = [body for lang, body in blocks if lang == "json"]
    assert json.loads(response) == sth
    worked = _DOC.split("the signed bytes are exactly:\n\n```\n", 1)[1].split("\n```", 1)[0]
    assert worked == _GOLDEN["signing_input"]


def test_the_doc_example_verifies_the_golden_and_rejects_a_changed_head():
    verify_sth = _doc_verify_sth()
    did = {"verificationMethod": [_GOLDEN["public_key"]["verification_method"]]}
    assert verify_sth(_GOLDEN["sth"], did) == _GOLDEN["signing_input"].encode()
    with pytest.raises(InvalidSignature):
        verify_sth(dict(_GOLDEN["sth"], tree_size=_GOLDEN["sth"]["tree_size"] + 1), did)
    # A key_id and DID fragment that both name a key other than the one given.
    method = dict(_GOLDEN["public_key"]["verification_method"], id="did:web:x#0000000000000000")
    sig = dict(_GOLDEN["sth"]["signature"], key_id="0000000000000000")
    with pytest.raises(ValueError, match="key_id"):
        verify_sth(dict(_GOLDEN["sth"], signature=sig), {"verificationMethod": [method]})
    # A key that is not Ed25519.
    jwk = dict(_GOLDEN["public_key"]["verification_method"]["publicKeyJwk"], crv="X25519")
    method = dict(_GOLDEN["public_key"]["verification_method"], publicKeyJwk=jwk)
    with pytest.raises(ValueError, match="Ed25519"):
        verify_sth(_GOLDEN["sth"], {"verificationMethod": [method]})


@pytest.mark.parametrize(
    "signing_input",
    [
        # The timestamp as the JSON shows it, ending in "Z".
        lambda s: {"root_hash": s["root_hash"], "timestamp": s["timestamp"], "tree_size": s["tree_size"]},
        # Another tree size.
        lambda s: {
            "root_hash": s["root_hash"], "timestamp": s["timestamp"][:-1] + "+00:00", "tree_size": s["tree_size"] + 1,
        },
    ],
    ids=["z-form", "tree-size"],
)
def test_other_bytes_do_not_verify_under_the_golden_signature(signing_input):
    sth = _GOLDEN["sth"]
    data = json.dumps(signing_input(sth), sort_keys=True, separators=(",", ":")).encode()
    with pytest.raises(InvalidSignature):
        _golden_key().verify(bytes.fromhex(sth["signature"]["signature"]), data)


def test_sth_response_carries_the_signed_timestamp_string(client):
    """``signed_timestamp`` is the string the signature covers (capsule-anchor#144); ``timestamp``
    stays as served before, so a verifier that rewrites its "Z" keeps working."""
    _register(client, _statement(Ed25519PrivateKey.generate(), b"signed-timestamp"))
    sth = client.get("/anchor/sth").json()
    assert sth["timestamp"].endswith("Z")
    assert sth["signed_timestamp"] == sth["timestamp"][:-1] + "+00:00"
    signed = json.dumps(
        {"root_hash": sth["root_hash"], "timestamp": sth["signed_timestamp"], "tree_size": sth["tree_size"]},
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    key = _key_for(client.get("/.well-known/did.json").json(), sth["signature"]["key_id"])
    key.verify(bytes.fromhex(sth["signature"]["signature"]), signed)
