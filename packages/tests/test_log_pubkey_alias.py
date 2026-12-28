"""GET /anchor/log-pubkey is the route the docs teach; GET /anchor/authority-pubkey
stays served as a permanent alias with the same body, so existing callers keep
working (the same pattern as POST /register and its legacy alias POST /v1/digest).
"""
import importlib.util
from pathlib import Path

import httpx
import pytest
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


def _smoke_example():
    path = Path(__file__).parents[2] / "examples/cross-witness-checkpoint-smoke/submit_checkpoint.py"
    spec = importlib.util.spec_from_file_location("submit_checkpoint_example", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize(
    ("canonical_status", "expected_paths"),
    [
        (200, ["/anchor/log-pubkey"]),
        (404, ["/anchor/log-pubkey", "/anchor/authority-pubkey"]),
        (500, ["/anchor/log-pubkey"]),
    ],
)
def test_the_smoke_example_falls_back_to_the_alias_only_on_404(canonical_status, expected_paths):
    body = TestClient(create_app()).get("/anchor/log-pubkey").json()
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.path)
        status = canonical_status if request.url.path == "/anchor/log-pubkey" else 200
        return httpx.Response(status, json=body)

    example = _smoke_example()
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        if canonical_status == 500:
            with pytest.raises(httpx.HTTPStatusError):
                example.log_pubkey_pem("https://witness.example", client)
        else:
            assert example.log_pubkey_pem("https://witness.example", client)[1] == body["key_id"]
    assert seen == expected_paths
