"""capsule-anchor#109: a rate-limit 429 says when to come back."""

from __future__ import annotations

import base64

import pytest
from capsule_anchor.anchoring import router
from capsule_anchor.app import create_app
from fastapi.testclient import TestClient


@pytest.mark.parametrize(
    "path,request_args",
    [
        ("/checkpoints", {"content": b"x", "headers": {"Content-Type": "application/cose"}}),
        ("/entries", {"content": b"x", "headers": {"Content-Type": "application/cose"}}),
        ("/transparency/register-statement", {"json": {"signed_statement_b64": base64.b64encode(b"x").decode()}}),
        ("/register", {"json": {"capsule_id": "0" * 64}}),
    ],
)
def test_a_rate_limited_post_carries_retry_after(monkeypatch, path, request_args):
    client = TestClient(create_app())
    monkeypatch.setattr(router._POST_LIMITER, "_max", 0)  # /entries holds its own reference
    response = client.post(path, **request_args)
    assert response.status_code == 429, response.text
    assert int(response.headers["retry-after"]) > 0
