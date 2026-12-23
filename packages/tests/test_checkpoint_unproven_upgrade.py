"""A store written by 0441b64, the release before the read held at the last proven checkpoint.

``fixtures/store_0441b64.sql`` is that code's own SQLite dump, under policy ``warn``:
``native`` proven at 4 and 7, then a second history at 15 without a proof;
``json-log`` (JSON form) at 4 and 7; ``foreign-log`` (foreign accumulator) at 4 and 7;
``slot-log`` proven at 4 and 7, a second history at 11 without a proof, then the
proven 11. The older release kept only the unproven record at 11, so the read holds
at 7 until the log's next checkpoint."""

import json
import sqlite3
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from capsule_anchor.anchoring import router
from capsule_anchor.anchoring.service import AnchorerService
from capsule_anchor.anchoring.store import SqliteLogStore
from capsule_anchor.app import create_app
from tests.signed_read import signed_read_headers
from tests.test_checkpoint_continuity import _Log, _post_checkpoint, _proof_claim

DUMP = Path(__file__).parent / "fixtures" / "store_0441b64.sql"
# The fixture's test keys: 32 bytes of 1 to 4.
KEYS = {
    name: Ed25519PrivateKey.from_private_bytes(bytes([i]) * 32)
    for i, name in enumerate(("native", "json-log", "foreign-log", "slot-log"), 1)
}


@pytest.fixture(params=[True, False], ids=["enrolled", "enrollment-removed"])
def upgraded(request, monkeypatch, tmp_path):
    def public(name):
        return KEYS[name].public_key().public_bytes_raw().hex()

    submitters = tmp_path / "submitters.json"
    submitters.write_text(
        json.dumps(
            [] if not request.param else [
                {
                    "log_id": "json-log",
                    "pubkey_hex": public("json-log"),
                    "accumulator": "native_mmr",
                    "wire_form": "json-ed25519",
                },
                {
                    "log_id": "foreign-log",
                    "pubkey_hex": public("foreign-log"),
                    "accumulator": "foreign",
                    "wire_form": "cose",
                },
            ]
        )
    )
    monkeypatch.setenv("CAPSULE_ANCHOR_CHECKPOINT_SUBMITTERS_FILE", str(submitters))
    database = tmp_path / "anchor.db"
    with sqlite3.connect(database) as db:
        db.executescript(DUMP.read_text())
    client = TestClient(create_app())
    router.configure_service(
        AnchorerService(
            attestor=router.get_service()._attestor,
            store=SqliteLogStore(str(database)),
            receipt_issuer="did:web:localhost",
        )
    )
    return client


@pytest.mark.parametrize(
    "log_id,size,unproven", [("native", 7, [15]), ("json-log", 7, []), ("foreign-log", 7, [])]
)
def test_the_read_after_the_upgrade(upgraded, log_id, size, unproven):
    response = upgraded.get(f"/checkpoints/{log_id}", headers=signed_read_headers(KEYS[log_id], log_id))
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["mmr_size"] == size
    assert [u["mmr_size"] for u in body["unproven"]] == unproven


def test_the_next_proven_checkpoint_moves_a_log_whose_position_was_taken(upgraded):
    key, log = KEYS["slot-log"], _Log("slot-log")

    def read():
        response = upgraded.get("/checkpoints/slot-log", headers=signed_read_headers(key, "slot-log"))
        assert response.status_code == 200, response.text
        return response.json()

    held = read()
    assert (held["mmr_size"], [u["mmr_size"] for u in held["unproven"]]) == (7, [11])
    assert [e["mmr_size"] for e in held["equivocations"]] == [11]
    while log._store.size() < 15:
        log.grow_leaves(1)
    cose = log.checkpoint_cose(
        key, size=15, prev_size=11, issued_at="2026-09-06T00:15:00Z",
        consistency_proof=_proof_claim(log.proof(11, 15)),
    )
    status, body = _post_checkpoint(upgraded, cose)
    assert status == 200, body
    assert read()["mmr_size"] == 15
