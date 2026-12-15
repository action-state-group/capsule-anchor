"""SCRAPI resources (draft-ietf-scitt-scrapi-11 s1.1) and the origin rule behind
``GET /entries/{id}`` (capsule-anchor#188)."""

from __future__ import annotations

import base64
import json

import cbor2
import pytest
from capsule_anchor.anchoring.checkpoint_json import (
    CLL_CHECKPOINT_JSON_CONTENT_TYPE,
    parse_and_verify_checkpoint_json,
)
from capsule_anchor.anchoring.router import get_service, get_submitters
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

from .pg_isolation import TEST_DATABASE_URL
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
    cose = _checkpoint_cose(
        key, log_id="entries-cose/v1", mmr_size=10, new_peaks=_peaks_for("e-c-10")
    )
    status, body = _post_checkpoint(client, cose)
    assert status == 200, body
    assert client.get(f"/entries/{body['entry_hash']}").status_code == 404
    # The same statement resubmitted, and a plain registration of the same digest, stay 404.
    status, again = _post_checkpoint(client, cose)
    assert status == 200, again
    assert client.get(f"/entries/{again['entry_hash']}").status_code == 404
    for e in client.get("/anchor/transparency-log").json():
        assert client.get(f"/entries/{e['payload_hash']}").status_code == 404
    # A plain /register of the same digest is its own registration with its own receipt: from
    # then on the id resolves, to the plain receipt and never to the checkpoint's.
    from capsule_anchor.anchoring.checkpoint_cose import parse_and_verify_checkpoint_cose
    from capsule_anchor.anchoring.router import get_submitters
    from capsule_anchor.anchoring.service import _checkpoint_digest

    cp = parse_and_verify_checkpoint_cose(cose, allowlist=get_submitters())
    plain = client.post("/register", json={"capsule_id": _checkpoint_digest(cp)}).json()
    assert plain["entry_hash"] == body["entry_hash"]
    assert plain["receipt_b64"] != body["receipt_b64"]
    served = client.get(f"/entries/{body['entry_hash']}")
    assert served.status_code == 200
    assert served.content == base64.b64decode(plain["receipt_b64"])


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
    again = client.post(
        "/checkpoints",
        content=json.dumps(cp).encode(),
        headers={"Content-Type": CLL_CHECKPOINT_JSON_CONTENT_TYPE},
    )
    assert again.status_code == 200, again.text
    assert client.get(f"/entries/{entry_hash}").status_code == 404
    # A plain /register of the checkpoint's own digest hits the cached receipt and keeps its origin.
    from capsule_anchor.anchoring.service import _checkpoint_digest

    parsed = parse_and_verify_checkpoint_json(json.dumps(cp).encode(), allowlist=get_submitters())
    plain = client.post("/register", json={"capsule_id": _checkpoint_digest(parsed)})
    assert plain.status_code == 200, plain.text
    assert client.get(f"/entries/{plain.json()['entry_hash']}").status_code == 404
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
    svc._store.put_statement(reg["entry_hash"], b"other", 9, 9, origin="checkpoint")
    # Neither the receipt nor its origin is replaced by a later write.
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


def test_a_kid_equal_to_another_kids_base64url_form_fails_startup(monkeypatch, tmp_path):
    old = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    other = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    alias = base64.urlsafe_b64encode(b"old").rstrip(b"=").decode()  # "b2xk"
    path = tmp_path / "retired.json"
    path.write_text(
        json.dumps(
            [
                {"kid": "old", "public_key_hex": old.hex()},
                {"kid": alias, "public_key_hex": other.hex()},
            ]
        )
    )
    monkeypatch.setenv(RETIRED_KEYS_ENV, str(path))
    with pytest.raises(ValueError, match="share the URL form"):
        create_app()


def test_a_retired_kid_equal_to_the_current_kid_with_another_key_fails_startup(monkeypatch, tmp_path):
    current_kid = TestClient(create_app()).get("/anchor/authority-pubkey").json()["key_id"]
    other = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    path = tmp_path / "retired.json"
    path.write_text(json.dumps([{"kid": current_kid, "public_key_hex": other.hex()}]))
    monkeypatch.setenv(RETIRED_KEYS_ENV, str(path))
    # The ephemeral test key differs per app, so the retired entry names a different key.
    with pytest.raises(ValueError):
        from capsule_anchor.anchoring.scrapi import _Key, check_aliases

        check_aliases([_Key(current_kid, b"\x01" * 32), _Key(current_kid, other)])


def test_a_kid_listed_twice_in_the_retired_file_fails_startup(monkeypatch, tmp_path):
    pub = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
    path = tmp_path / "retired.json"
    path.write_text(json.dumps([{"kid": "a", "public_key_hex": pub}] * 2))
    with pytest.raises(ValueError, match="twice"):
        load_retired_keys(str(path))


def test_openapi_declares_the_real_media_types(client):
    paths = client.get("/openapi.json").json()["paths"]
    assert "application/cose" in paths["/entries/{entry_id}"]["get"]["responses"]["200"]["content"]
    assert (
        "application/cbor"
        in paths["/.well-known/scitt-keys"]["get"]["responses"]["200"]["content"]
    )
    assert PROBLEM_CONTENT_TYPE in paths["/entries/{entry_id}"]["get"]["responses"]["404"]["content"]


def test_memory_store_keeps_the_first_write_and_prunes_origin_with_the_receipt():
    from capsule_anchor.anchoring.store import InMemoryLogStore

    store = InMemoryLogStore()
    store.put_statement("a", b"1", 0, 1)  # no origin: never public
    store.put_statement("a", b"2", 0, 1, origin="plain")  # a later write does not make it public
    assert store.get_statement("a") == (b"1", 0, 1)
    assert store.get_public_statement("a") is None
    store.put_statement("b", b"3", 0, 1, origin="plain")
    store.put_statement("b", b"4", 0, 1, origin="checkpoint")
    assert store.get_public_statement("b") == (b"3", 0, 1)

    from datetime import UTC, datetime, timedelta

    from capsule_anchor.contracts.types import Signature, TransparencyLogEntry

    store.append_entry(
        TransparencyLogEntry(
            log_index=0,
            logged_at=datetime(2020, 1, 1, tzinfo=UTC),
            kind="scitt_statement",
            payload_hash="00" * 32,
            log_signature=Signature(alg="ed25519", key_id="k", signature="00", created_at=datetime(2020, 1, 1, tzinfo=UTC)),
            prev_log_hash=None,
        )
    )
    assert store.prune_statements_older_than(datetime.now(UTC) + timedelta(days=1)) == 2
    assert store.get_public_statement("b") is None
    store.put_statement("b", b"5", 0, 1)  # written again after the prune, with no origin
    assert store.get_public_statement("b") is None
    store.put_statement("c", b"6", 0, 1, origin="plain")
    assert store.get_public_statement("c") == (b"6", 0, 1)


@pytest.mark.skipif(TEST_DATABASE_URL is None, reason="CAPSULE_ANCHOR_TEST_DATABASE_URL not set")
def test_postgres_store_upgrades_an_old_submitted_statements_table():
    import os

    import psycopg
    from capsule_anchor.anchoring.store import PostgresLogStore

    url = os.environ["CAPSULE_ANCHOR_DATABASE_URL"]
    with psycopg.connect(url, autocommit=True) as conn:
        conn.execute(
            "CREATE TABLE submitted_statements (entry_hash TEXT PRIMARY KEY, receipt BYTEA NOT NULL, "
            "leaf_index BIGINT NOT NULL, tree_size BIGINT NOT NULL)"
        )
        conn.execute("INSERT INTO submitted_statements VALUES ('legacy', '\\x01', 0, 1)")
    store = PostgresLogStore(url)
    assert store.get_statement("legacy") is not None
    assert store.get_public_statement("legacy") is None
    store.put_statement("p", b"\x02", 1, 2, origin="plain")
    assert store.get_public_statement("p") == (b"\x02", 1, 2)
    PostgresLogStore(url)  # a second start-up on the upgraded table
