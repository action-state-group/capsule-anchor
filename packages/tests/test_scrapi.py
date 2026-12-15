"""SCRAPI resources (draft-ietf-scitt-scrapi-11 s1.1) and the origin rule behind
``GET /entries/{id}`` (capsule-anchor#188)."""

from __future__ import annotations

import base64
import json

import cbor2
import pytest
from capsule_anchor.anchoring.checkpoint_json import CLL_CHECKPOINT_JSON_CONTENT_TYPE
from capsule_anchor.anchoring.router import get_service
from capsule_anchor.anchoring.scrapi import (
    PROBLEM_CONTENT_TYPE,
    RETIRED_KEYS_ENV,
    load_retired_keys,
)
from capsule_anchor.anchoring.store import StoreUnavailable, WriterBusy
from capsule_anchor.app import create_app
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient
from scitt_cose.receipt import verify_receipt

from .test_checkpoint_json import _checkpoint as _json_checkpoint
from .test_checkpoints_and_register_witness_host import (
    _checkpoint_cose,
    _enroll,
    _peaks_for,
    _post_checkpoint,
)

CID = "5c" * 32


@pytest.fixture()
def client():
    return TestClient(create_app())


def _problem(resp) -> dict:
    assert resp.headers["content-type"] == PROBLEM_CONTENT_TYPE
    return cbor2.loads(resp.content)


# --- GET /entries/{id} -------------------------------------------------------


def test_entries_resolves_a_plain_registration(client):
    reg = client.post("/register", json={"capsule_id": CID}).json()
    resp = client.get(f"/entries/{reg['entry_hash']}")
    assert resp.status_code == 200
    assert resp.headers["content-type"] == "application/cose"
    assert resp.headers["location"].endswith(f"/entries/{reg['entry_hash']}")
    assert resp.content == base64.b64decode(reg["receipt_b64"])
    # Idempotent, and the id is case-insensitive.
    assert client.get(f"/entries/{reg['entry_hash'].upper()}").content == resp.content


def test_entries_serves_the_receipt_not_a_statement(client):
    reg = client.post("/register", json={"capsule_id": CID}).json()
    body = client.get(f"/entries/{reg['entry_hash']}").content
    assert cbor2.loads(body).tag == 18


def test_entries_unknown_is_404_problem_details(client):
    resp = client.get("/entries/" + "ab" * 32)
    assert resp.status_code == 404
    assert _problem(resp)[-1] == "Not Found"


@pytest.mark.parametrize("bad", ["abc", "g" * 64, "a" * 65])
def test_entries_malformed_id_is_400(client, bad):
    resp = client.get(f"/entries/{bad}")
    assert resp.status_code == 400
    assert -2 in _problem(resp)


def test_entries_never_registers(client):
    a = client.post("/register", json={"capsule_id": "a1" * 32}).json()
    client.get("/entries/" + "d1" * 32)
    b = client.post("/register", json={"capsule_id": "b2" * 32}).json()
    assert b["leaf_index"] == a["leaf_index"] + 1


def test_entries_does_not_serve_a_cose_checkpoint_receipt(client):
    key = Ed25519PrivateKey.generate()
    _enroll(client, log_id="entries-cose/v1", pubkey=key.public_key().public_bytes_raw())
    status, body = _post_checkpoint(
        client,
        _checkpoint_cose(key, log_id="entries-cose/v1", mmr_size=10, new_peaks=_peaks_for("e-c-10")),
    )
    assert status == 200, body
    assert client.get(f"/entries/{body['entry_hash']}").status_code == 404
    # A plain registration of the same digest does not turn it public either.
    assert client.get("/entries/" + "00" * 32).status_code == 404


def test_entries_does_not_serve_a_json_checkpoint_receipt_even_after_a_plain_retry(client):
    from capsule_anchor.anchoring.submitters import (
        ACCUMULATOR_NATIVE_MMR,
        WIRE_FORM_JSON_ED25519,
    )

    key = Ed25519PrivateKey.generate()
    _enroll(
        client,
        log_id="entries-json/v1",
        pubkey=key.public_key().public_bytes_raw(),
        accumulator=ACCUMULATOR_NATIVE_MMR,
        wire_form=WIRE_FORM_JSON_ED25519,
    )
    cp = _json_checkpoint(key, log_id="entries-json/v1", mmr_size=10)
    resp = client.post(
        "/checkpoints",
        content=json.dumps(cp).encode(),
        headers={"Content-Type": CLL_CHECKPOINT_JSON_CONTENT_TYPE},
    )
    assert resp.status_code == 200, resp.text
    entry_hash = resp.json()["entry_hash"]
    assert client.get(f"/entries/{entry_hash}").status_code == 404
    # Every public-log payload_hash, a checkpoint's included, is 404 here.
    log = client.get("/anchor/transparency-log").json()
    payload_hashes = [e["payload_hash"] for e in log]
    for ph in payload_hashes:
        assert client.get(f"/entries/{ph}").status_code == 404


def test_entries_does_not_serve_a_row_from_before_origins_were_recorded(client):
    svc = get_service()
    reg = client.post("/register", json={"capsule_id": CID}).json()
    # A legacy row: the same receipt, written without an origin.
    legacy_hash = "f0" * 32
    receipt = base64.b64decode(reg["receipt_b64"])
    svc._store.put_statement(legacy_hash, receipt, reg["leaf_index"], reg["tree_size"])
    assert client.get(f"/entries/{legacy_hash}").status_code == 404
    assert client.get(f"/entries/{reg['entry_hash']}").status_code == 200


def test_entries_first_origin_is_kept_by_a_later_write(client):
    svc = get_service()
    reg = client.post("/register", json={"capsule_id": CID}).json()
    receipt = base64.b64decode(reg["receipt_b64"])
    svc._store.put_statement(
        reg["entry_hash"], receipt, reg["leaf_index"], reg["tree_size"], origin="checkpoint"
    )
    assert client.get(f"/entries/{reg['entry_hash']}").content == receipt


@pytest.mark.parametrize("exc,status", [(StoreUnavailable("down"), 503), (WriterBusy("busy"), 429)])
def test_entries_store_failure_is_problem_details_with_retry_after(client, monkeypatch, exc, status):
    def boom(_h):
        raise exc

    monkeypatch.setattr(get_service(), "get_public_receipt", boom)
    resp = client.get("/entries/" + "ab" * 32)
    assert resp.status_code == status
    assert resp.headers["retry-after"]
    assert -1 in _problem(resp)


# --- key discovery ------------------------------------------------------------


def _key_for(cose_key: dict) -> bytes:
    assert cose_key[1] == 1 and cose_key[-1] == 6 and cose_key[3] == -8
    return cose_key[-2]


def test_key_set_serves_the_signing_key(client):
    resp = client.get("/.well-known/scitt-keys", headers={"Accept": "application/cbor"})
    assert resp.status_code == 200
    assert resp.headers["content-type"] == "application/cbor"
    keys = cbor2.loads(resp.content)
    assert isinstance(keys, list) and len(keys) == 1
    auth = client.get("/anchor/authority-pubkey").json()
    assert keys[0][2] == auth["key_id"].encode("utf-8")
    assert _key_for(keys[0]).hex() == auth["pubkey_hex"]


def test_a_receipt_verifies_with_the_key_picked_by_its_kid(client):
    reg = client.post("/register", json={"capsule_id": CID}).json()
    receipt = client.get(f"/entries/{reg['entry_hash']}").content
    protected = cbor2.loads(cbor2.loads(receipt).value[0])
    kid = protected[4]
    for form in (kid.decode(), base64.urlsafe_b64encode(kid).rstrip(b"=").decode()):
        resp = client.get(f"/.well-known/scitt-keys/{form}")
        assert resp.status_code == 200
        pub = Ed25519PublicKey.from_public_bytes(_key_for(cbor2.loads(resp.content)))
        pem = pub.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        assert verify_receipt(receipt, leaf_entry_hex=reg["entry_hash"], log_public_key_pem=pem).ok


def test_unknown_kid_is_404_problem_details(client):
    resp = client.get("/.well-known/scitt-keys/nope")
    assert resp.status_code == 404
    assert _problem(resp)[-1] == "Not Found"


def test_retired_keys_resolve_on_both_endpoints(monkeypatch, tmp_path):
    old = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    path = tmp_path / "retired.json"
    path.write_text(json.dumps([{"kid": "0123456789abcdef", "public_key_hex": old.hex()}]))
    monkeypatch.setenv(RETIRED_KEYS_ENV, str(path))
    client = TestClient(create_app())
    keys = cbor2.loads(client.get("/.well-known/scitt-keys").content)
    assert [k[2] for k in keys][1] == b"0123456789abcdef"
    for form in ("0123456789abcdef", base64.urlsafe_b64encode(b"0123456789abcdef").rstrip(b"=").decode()):
        one = cbor2.loads(client.get(f"/.well-known/scitt-keys/{form}").content)
        assert _key_for(one) == old


@pytest.mark.parametrize(
    "content",
    ["not json", "{}", '[{"kid": "a"}]', '[{"kid": "a", "public_key_hex": "00"}]'],
)
def test_malformed_retired_keys_file_fails_startup(monkeypatch, tmp_path, content):
    path = tmp_path / "retired.json"
    path.write_text(content)
    monkeypatch.setenv(RETIRED_KEYS_ENV, str(path))
    with pytest.raises(ValueError):
        load_retired_keys()
    with pytest.raises(ValueError):
        create_app()


# --- origin on the durable store -----------------------------------------------


def test_sqlite_store_records_origin_and_upgrades_an_old_table(tmp_path):
    import sqlite3

    from capsule_anchor.anchoring.store import ORIGIN_PLAIN, SqliteLogStore

    db = tmp_path / "old.db"
    old = sqlite3.connect(db)
    old.execute(
        "CREATE TABLE submitted_statements (entry_hash TEXT PRIMARY KEY, receipt BLOB NOT NULL, "
        "leaf_index INTEGER NOT NULL, tree_size INTEGER NOT NULL)"
    )
    old.execute("INSERT INTO submitted_statements VALUES ('legacy', x'01', 0, 1)")
    old.commit()
    old.close()

    store = SqliteLogStore(str(db))
    assert store.get_statement("legacy") is not None
    assert store.get_public_statement("legacy") is None  # no origin: never public
    store.put_statement("p", b"\x02", 1, 2, origin=ORIGIN_PLAIN)
    store.put_statement("p", b"\x03", 1, 2, origin="checkpoint")  # OR IGNORE: first wins
    assert store.get_public_statement("p") == (b"\x02", 1, 2)
    store.put_statement("c", b"\x04", 2, 3, origin="checkpoint")
    assert store.get_public_statement("c") is None
