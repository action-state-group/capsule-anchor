"""GET /anchor/log-pubkey is the route the docs teach; GET /anchor/authority-pubkey
stays served as a permanent alias with the same body, so existing callers keep
working (the same pattern as POST /register and its legacy alias POST /v1/digest).
"""
from capsule_anchor.app import create_app
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi.testclient import TestClient


def test_log_pubkey_and_alias_return_identical_bodies():
    client = TestClient(create_app())
    canonical = client.get("/anchor/log-pubkey")
    alias = client.get("/anchor/authority-pubkey")
    assert canonical.status_code == 200
    assert alias.status_code == 200
    assert canonical.content == alias.content
    assert canonical.headers["content-type"] == alias.headers["content-type"]


def test_log_pubkey_body_is_the_signing_key():
    client = TestClient(create_app())
    body = client.get("/anchor/log-pubkey").json()
    assert set(body) == {"pubkey_hex", "key_id"}
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(body["pubkey_hex"]))
    assert body["key_id"] == client.get("/health").json()["key_id"]


def test_both_paths_are_in_the_openapi_schema():
    paths = TestClient(create_app()).get("/openapi.json").json()["paths"]
    assert "get" in paths["/anchor/log-pubkey"]
    assert "get" in paths["/anchor/authority-pubkey"]
