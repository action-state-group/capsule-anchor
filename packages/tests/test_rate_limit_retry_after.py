"""capsule-anchor#109: a rate-limit 429 says when to come back."""

from __future__ import annotations

import base64

import pytest
from capsule_anchor.anchoring import router
from capsule_anchor.app import create_app
from fastapi.testclient import TestClient


@pytest.mark.parametrize(
    "path,request_args,seconds",
    [
        ("/checkpoints", {"content": b"x", "headers": {"Content-Type": "application/cose"}}, "60"),
        ("/checkpoints", {"content": b"{}", "headers": {"Content-Type": "application/cll-checkpoint+json"}}, "60"),
        ("/entries", {"content": b"x", "headers": {"Content-Type": "application/cose"}}, "5"),
        ("/transparency/register-statement", {"json": {"signed_statement_b64": base64.b64encode(b"x").decode()}}, "60"),
        ("/register", {"json": {"capsule_id": "0" * 64}}, "60"),
    ],
)
def test_a_rate_limited_post_carries_retry_after(monkeypatch, path, request_args, seconds):
    client = TestClient(create_app())
    monkeypatch.setattr(router._POST_LIMITER, "_max", 0)  # /entries holds its own reference
    response = client.post(path, **request_args)
    assert response.status_code == 429, response.text
    assert response.headers["retry-after"] == seconds
