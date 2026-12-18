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


@pytest.fixture(autouse=True)
def _own_post_limiter(monkeypatch):
    """Registrations here draw on a limiter of this module's own, not the shared 300/min budget
    later test modules in the same run use."""
    from capsule_anchor.anchoring import router as anchor_router
    from capsule_anchor.anchoring import scrapi as scrapi_module

    own = anchor_router._SlidingWindowLimiter(max_calls=300, window_s=60.0)
    monkeypatch.setattr(anchor_router, "_POST_LIMITER", own)
    monkeypatch.setattr(scrapi_module, "_POST_LIMITER", own)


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
    assert cose_key[1] == 1 and cose_key[-1] == 6 and 3 not in cose_key  # no alg: one key verifies -8 and -19 Receipts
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


def test_one_discovered_key_verifies_both_receipt_generations(client, monkeypatch):
    # Receipts issued before the switch carry alg -8; new ones carry -19. The key resource names no
    # alg, so the same discovered key verifies both.
    from capsule_anchor.anchoring import service

    def issue(alg, cid):
        monkeypatch.setattr(service, "_COSE_ALG_EDDSA", alg)
        reg = client.post("/register", json={"capsule_id": cid}).json()
        return reg, client.get(f"/entries/{reg['entry_hash']}").content

    old_reg, old = issue(-8, "ab" * 32)
    new_reg, new = issue(-19, "cd" * 32)
    assert cbor2.loads(cbor2.loads(old).value[0])[1] == -8
    assert cbor2.loads(cbor2.loads(new).value[0])[1] == -19
    kid = cbor2.loads(cbor2.loads(new).value[0])[4]
    for form in (kid.decode(), base64.urlsafe_b64encode(kid).rstrip(b"=").decode()):
        pub = _key_for(cbor2.loads(client.get(f"/.well-known/scitt-keys/{form}").content))
        for reg, receipt in ((old_reg, old), (new_reg, new)):
            assert _verify(receipt, reg["entry_hash"], pub).ok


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


# --- re-issue after a withdrawn key (capsule-anchor#191) ------------------------


def _withdrawn_setup(tmp_path, monkeypatch, *, withdrawn=True, issuer=None, checkpoint=False):
    """Register under key A on a SQLite log, then serve the same log under key B with A retired."""
    from capsule_anchor.anchoring import router as anchor_router
    from capsule_anchor.anchoring.router import configure_service
    from capsule_anchor.anchoring.service import AnchorerService

    # configure_service replaces the shared service; put it back after the test.
    monkeypatch.setattr(anchor_router, "_SERVICE", anchor_router._SERVICE)
    # Its own POST limiter, so these registrations do not count toward the shared 300/min budget
    # that later test modules in the same run draw on.
    monkeypatch.setattr(anchor_router, "_POST_LIMITER", anchor_router._SlidingWindowLimiter(max_calls=300, window_s=60.0))
    db = str(tmp_path / "log.db")
    old = AnchorerService(db_path=db)
    client = TestClient(create_app())
    configure_service(old)
    reg = client.post("/register", json={"capsule_id": CID}).json()
    if checkpoint:  # a checkpoint receipt signed by the same key, never served publicly
        key = Ed25519PrivateKey.generate()
        _enroll(client, log_id="withdrawn-cose/v1", pubkey=key.public_key().public_bytes_raw())
        cose = _checkpoint_cose(key, log_id="withdrawn-cose/v1", mmr_size=10, new_peaks=_peaks_for("w-c-10"))
        status, reg = _post_checkpoint(client, cose)
        assert status == 200, reg
    retired = tmp_path / "retired.json"
    retired.write_text(
        json.dumps(
            [{"kid": old.attestor.key_id, "public_key_hex": old.authority_pubkey().hex(), "withdrawn": withdrawn}]
        )
    )
    monkeypatch.setenv(RETIRED_KEYS_ENV, str(retired))
    new = AnchorerService(db_path=db, receipt_issuer=issuer)
    client = TestClient(create_app())  # reads the retired file
    configure_service(new)
    # The log grows after the first Receipt, so the proof is for an earlier tree size.
    for n in range(3):
        client.post("/register", json={"capsule_id": f"{n:02x}" * 32})
    return old, new, reg, client


def _verify(receipt, entry_hash, pub: bytes):
    pem = Ed25519PublicKey.from_public_bytes(pub).public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    return verify_receipt(receipt, leaf_entry_hex=entry_hash, log_public_key_pem=pem)


def test_a_withdrawn_key_gets_the_receipt_re_signed_at_the_same_leaf(tmp_path, monkeypatch):
    old, new, reg, client = _withdrawn_setup(tmp_path, monkeypatch)
    original = base64.b64decode(reg["receipt_b64"])
    size_before = new.get_sth().tree_size
    resp = client.get(f"/entries/{reg['entry_hash']}")
    assert resp.status_code == 200
    fresh = resp.content
    assert fresh != original
    assert new.get_sth().tree_size == size_before  # no new leaf
    assert _verify(original, reg["entry_hash"], old.authority_pubkey()).ok
    assert _verify(fresh, reg["entry_hash"], new.authority_pubkey()).ok
    assert not _verify(fresh, reg["entry_hash"], old.authority_pubkey()).ok
    o, f = cbor2.loads(original).value, cbor2.loads(fresh).value
    po, pf = cbor2.loads(o[0]), cbor2.loads(f[0])
    assert pf[4] == new.attestor.key_id.encode()
    assert pf[15][6] == po[15][6]  # iat is the registration time, kept
    assert pf[15][2] == po[15][2]  # sub
    assert o[1] == f[1]  # same inclusion proof: same leaf, tree size and path
    assert pf[15][1] == new.receipt_issuer
    # The withdrawn key is still published, so the old Receipt still verifies.
    kids = [k[2] for k in cbor2.loads(client.get("/.well-known/scitt-keys").content)]
    assert old.attestor.key_id.encode() in kids
    assert client.get(f"/.well-known/scitt-keys/{old.attestor.key_id}").status_code == 200
    # Asking again re-signs again from the same stored Receipt; the stored bytes never change.
    assert _verify(client.get(f"/entries/{reg['entry_hash']}").content, reg["entry_hash"], new.authority_pubkey()).ok
    assert new.get_public_receipt(reg["entry_hash"])[0] == original


def test_a_receipt_already_under_the_current_key_is_returned_as_stored(tmp_path, monkeypatch):
    _old, new, _reg, client = _withdrawn_setup(tmp_path, monkeypatch)
    mine = client.post("/register", json={"capsule_id": "7e" * 32}).json()
    assert client.get(f"/entries/{mine['entry_hash']}").content == base64.b64decode(mine["receipt_b64"])


def test_a_retired_key_that_is_not_withdrawn_leaves_the_receipt_as_issued(tmp_path, monkeypatch):
    _old, _new, reg, client = _withdrawn_setup(tmp_path, monkeypatch, withdrawn=False)
    assert client.get(f"/entries/{reg['entry_hash']}").content == base64.b64decode(reg["receipt_b64"])


def test_a_stable_configured_issuer_is_kept(tmp_path, monkeypatch):
    _old, new, reg, client = _withdrawn_setup(tmp_path, monkeypatch, issuer="did:web:example.test")
    fresh = client.get(f"/entries/{reg['entry_hash']}").content
    assert cbor2.loads(cbor2.loads(fresh).value[0])[15][1] == "did:web:example.test"


def test_a_checkpoint_entry_is_still_refused_when_its_key_is_withdrawn(tmp_path, monkeypatch):
    _old, _new, reg, client = _withdrawn_setup(tmp_path, monkeypatch, checkpoint=True)
    assert client.get(f"/entries/{reg['entry_hash']}").status_code == 404


def test_a_row_that_does_not_match_its_leaf_is_not_re_signed(tmp_path, monkeypatch):
    from capsule_anchor.anchoring.service import ReceiptReissueError

    old, new, reg, _client = _withdrawn_setup(tmp_path, monkeypatch)
    receipt = base64.b64decode(reg["receipt_b64"])
    inc = cbor2.loads(cbor2.loads(receipt).value[1][396][-1][0])
    size, leaf = inc[0], inc[1]
    with pytest.raises(ReceiptReissueError):  # another entry's hash
        new.reissue_public_receipt("cd" * 32, receipt, leaf, size, old.authority_pubkey())
    other = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    with pytest.raises(ReceiptReissueError):  # the Receipt was not signed by the stated key
        new.reissue_public_receipt(reg["entry_hash"], receipt, leaf, size, other)
    with pytest.raises(ReceiptReissueError):  # a position the log does not have
        new.reissue_public_receipt(reg["entry_hash"], receipt, 999, 1000, old.authority_pubkey())


def test_a_reissue_failure_answers_503_and_signs_nothing(tmp_path, monkeypatch):
    from capsule_anchor.anchoring.service import ReceiptReissueError

    _old, new, reg, client = _withdrawn_setup(tmp_path, monkeypatch)

    def boom(*_a, **_k):
        raise ReceiptReissueError("mismatch")

    monkeypatch.setattr(new, "reissue_public_receipt", boom)
    resp = client.get(f"/entries/{reg['entry_hash']}")
    assert resp.status_code == 503
    assert resp.headers["retry-after"]


@pytest.mark.parametrize("value", ["true", '"yes"', "1", "null"])
def test_a_non_boolean_withdrawn_fails_startup(monkeypatch, tmp_path, value):
    path = tmp_path / "retired.json"
    path.write_text('[{"kid": "a", "public_key_hex": "' + "00" * 32 + '", "withdrawn": ' + value + "}]")
    monkeypatch.setenv(RETIRED_KEYS_ENV, str(path))
    if value == "true":
        assert load_retired_keys()[0].withdrawn is True
    else:
        with pytest.raises(ValueError):
            load_retired_keys()


def test_a_retired_entry_without_the_marking_is_not_withdrawn(tmp_path):
    path = tmp_path / "retired.json"
    path.write_text('[{"kid": "a", "public_key_hex": "' + "00" * 32 + '"}]')
    assert load_retired_keys(str(path))[0].withdrawn is False


def test_a_malformed_stored_receipt_is_503_when_a_key_is_withdrawn(tmp_path, monkeypatch):
    _old, new, reg, client = _withdrawn_setup(tmp_path, monkeypatch)
    good = new.get_public_receipt(reg["entry_hash"])
    for bad in (good[0][:-1], b"\x00", cbor2.dumps(cbor2.CBORTag(18, [good[0], {}, None, None]))):
        monkeypatch.setattr(new, "get_public_receipt", lambda _h, bad=bad: (bad, good[1], good[2]))
        resp = client.get(f"/entries/{reg['entry_hash']}")
        assert resp.status_code == 503 and resp.headers["retry-after"]


def test_operational_failures_while_re_signing_are_503_without_detail(tmp_path, monkeypatch):
    _old, new, reg, client = _withdrawn_setup(tmp_path, monkeypatch)

    def fail(_payload):
        raise ValueError("internal detail")

    monkeypatch.setattr(new.attestor, "attest", fail)
    resp = client.get(f"/entries/{reg['entry_hash']}")
    assert resp.status_code == 503
    assert "internal detail" not in repr(_problem(resp))



def test_a_log_that_cannot_be_read_while_re_signing_is_503(tmp_path, monkeypatch):
    _old, new, reg, client = _withdrawn_setup(tmp_path, monkeypatch)

    def lost_entry():
        raise RuntimeError("log entry missing")

    monkeypatch.setattr(new, "_sync_log", lost_entry)
    assert client.get(f"/entries/{reg['entry_hash']}").status_code == 503


def test_a_mistyped_kid_or_a_failing_current_key_lookup_is_503_when_a_key_is_withdrawn(tmp_path, monkeypatch):
    _old, new, reg, client = _withdrawn_setup(tmp_path, monkeypatch)
    good = new.get_public_receipt(reg["entry_hash"])
    sign1 = cbor2.loads(good[0]).value
    protected = cbor2.loads(sign1[0])
    for kid in (protected[4].decode(), 7, None):  # text, integer and null instead of a byte string
        bad = cbor2.dumps(cbor2.CBORTag(18, [cbor2.dumps({**protected, 4: kid}), sign1[1], None, sign1[3]]))
        monkeypatch.setattr(new, "get_public_receipt", lambda _h, bad=bad: (bad, good[1], good[2]))
        assert client.get(f"/entries/{reg['entry_hash']}").status_code == 503
    monkeypatch.setattr(new, "get_public_receipt", lambda _h: good)

    def timeout():
        raise TimeoutError("kms")

    monkeypatch.setattr(new, "authority_pubkey", timeout)
    resp = client.get(f"/entries/{reg['entry_hash']}")
    assert resp.status_code == 503 and "kms" not in repr(_problem(resp))


# --- POST /entries (capsule-anchor#207) ---------------------------------------

import hashlib  # noqa: E402

from capsule_anchor.anchoring import scrapi as _scrapi_module  # noqa: E402
from capsule_anchor.anchoring.store import ORIGIN_CHECKPOINT  # noqa: E402

_COSE = {"Content-Type": "application/cose"}


def _statement(seed: str = "e1", *, log_id: str | None = None):
    key = Ed25519PrivateKey.generate()
    cose = _checkpoint_cose(
        key, log_id=log_id or f"entries-{seed}/v1", mmr_size=10, new_peaks=_peaks_for(f"entries-{seed}-10")
    )
    return key, cose


def _witness_verify(client, receipt: bytes, entry_hex: str):
    return _verify(receipt, entry_hex, get_service().authority_pubkey())


def test_post_entries_returns_a_receipt_whose_leaf_is_the_anchor(client):
    _key, cose = _statement("ok")
    anchor = hashlib.sha256(cose).hexdigest()
    resp = client.post("/entries", content=cose, headers=_COSE)
    assert resp.status_code == 201
    assert resp.headers["content-type"] == "application/cose"
    assert resp.headers["location"].endswith(f"/entries/{anchor}")
    # The leaf is the 32 raw octets of the anchor (interop profile v1 6.2.2), not a Sig_structure digest.
    assert _witness_verify(client, resp.content, anchor).ok
    assert not _witness_verify(client, resp.content, hashlib.sha256(b"other").hexdigest()).ok
    # Read back under the same id, byte for byte.
    got = client.get(f"/entries/{anchor}")
    assert got.status_code == 200 and got.content == resp.content


def test_post_entries_is_idempotent_and_appends_one_leaf(client):
    _key, cose = _statement("idem")
    first = client.post("/entries", content=cose, headers=_COSE)
    size = get_service().get_sth().tree_size
    again = client.post("/entries", content=cose, headers=_COSE)
    assert again.status_code == 201 and again.content == first.content
    assert get_service().get_sth().tree_size == size


def test_post_entries_refuses_what_is_not_a_checkpoint_statement(client):
    size = get_service().get_sth().tree_size
    for body in (b"\x00" * 40, cbor2.dumps({"a": 1}), cbor2.dumps(cbor2.CBORTag(18, [b"", {}, b"x", b"s" * 64]))):
        assert client.post("/entries", content=body, headers=_COSE).status_code == 400
    assert client.post("/entries", content=b"", headers=_COSE).status_code == 400
    assert get_service().get_sth().tree_size == size


def test_post_entries_refuses_a_wrong_media_type(client):
    _key, cose = _statement("ct")
    for headers in ({"Content-Type": "application/json"}, {}):
        assert client.post("/entries", content=cose, headers=headers).status_code == 400


def test_post_entries_refuses_a_body_over_the_cap(client):
    from capsule_anchor.anchoring.service import MAX_STATEMENT_BYTES

    resp = client.post("/entries", content=b"\x00" * (MAX_STATEMENT_BYTES + 1), headers=_COSE)
    assert resp.status_code == 413
    assert -1 in _problem(resp)


def test_post_entries_refuses_a_signature_that_does_not_verify(client):
    _key, cose = _statement("badsig")
    tampered = cose[:-1] + bytes([cose[-1] ^ 1])
    size = get_service().get_sth().tree_size
    assert client.post("/entries", content=tampered, headers=_COSE).status_code == 401
    assert get_service().get_sth().tree_size == size


def test_post_entries_refuses_another_key_for_an_enrolled_issuer(client):
    key = Ed25519PrivateKey.generate()
    _enroll(client, log_id="entries-enrolled/v1", pubkey=key.public_key().public_bytes_raw())
    good = _checkpoint_cose(key, log_id="entries-enrolled/v1", mmr_size=10, new_peaks=_peaks_for("en-10"))
    assert client.post("/entries", content=good, headers=_COSE).status_code == 201
    other = Ed25519PrivateKey.generate()
    forged = _checkpoint_cose(other, log_id="entries-enrolled/v1", mmr_size=11, new_peaks=_peaks_for("en-11"))
    assert client.post("/entries", content=forged, headers=_COSE).status_code == 401


@pytest.mark.parametrize("headers", [{"Checkpoint-Key": "not-a-key"}])
def test_post_entries_maps_a_malformed_key_header_to_400(client, headers):
    _key, cose = _statement("hdr")
    assert client.post("/entries", content=cose, headers={**_COSE, **headers}).status_code == 400


def test_post_entries_is_rate_limited(client, monkeypatch):
    class _Closed:
        def is_allowed(self, key: str = "global") -> bool:
            return False

    monkeypatch.setattr(_scrapi_module, "_POST_LIMITER", _Closed())
    _key, cose = _statement("rl")
    resp = client.post("/entries", content=cose, headers=_COSE)
    assert resp.status_code == 429 and resp.headers["retry-after"]


@pytest.mark.parametrize("exc,status", [(StoreUnavailable("down"), 503), (WriterBusy("busy"), 429)])
def test_post_entries_store_failure_is_problem_details(client, monkeypatch, exc, status):
    def boom(*_a):
        raise exc

    monkeypatch.setattr(get_service(), "register_entry", boom)
    _key, cose = _statement("store")
    resp = client.post("/entries", content=cose, headers=_COSE)
    assert resp.status_code == status and resp.headers["retry-after"]


def test_post_entries_refuses_bytes_a_non_public_row_already_holds(client):
    _key, cose = _statement("conflict")
    anchor = hashlib.sha256(cose).hexdigest()
    get_service()._store.put_statement(anchor, b"r", 0, 1, origin=ORIGIN_CHECKPOINT)
    size = get_service().get_sth().tree_size
    assert client.post("/entries", content=cose, headers=_COSE).status_code == 409
    assert get_service().get_sth().tree_size == size


def test_post_entries_moves_no_checkpoint_state_and_leaves_checkpoints_alone(client):
    key = Ed25519PrivateKey.generate()
    _enroll(client, log_id="entries-state/v1", pubkey=key.public_key().public_bytes_raw())
    cose = _checkpoint_cose(key, log_id="entries-state/v1", mmr_size=10, new_peaks=_peaks_for("st-10"))
    assert client.post("/entries", content=cose, headers=_COSE).status_code == 201
    # The log's first checkpoint is still its first: no witness state was written by /entries.
    status, body = _post_checkpoint(client, cose)
    assert status == 200, body
    assert body["continuity_grade"] == "first-seen"


def test_register_statement_does_not_answer_from_an_entries_row(client):
    _key, cose = _statement("order")
    anchor = hashlib.sha256(cose).hexdigest()
    posted = client.post("/entries", content=cose, headers=_COSE)
    assert posted.status_code == 201
    reg = client.post(
        "/transparency/register-statement", json={"signed_statement_b64": base64.b64encode(cose).decode()}
    )
    assert reg.status_code == 200, reg.text
    body = reg.json()
    # A fresh sig_structure registration, not the legacy-hash fallback onto the /entries row.
    assert body["entry_hash_scheme"] == "sig_structure"
    assert body["entry_hash"] != anchor
    # And the /entries Receipt is still what its id serves.
    assert client.get(f"/entries/{anchor}").content == posted.content


def test_post_entries_after_register_statement_covers_the_anchor(client):
    _key, cose = _statement("order2")
    anchor = hashlib.sha256(cose).hexdigest()
    reg = client.post(
        "/transparency/register-statement", json={"signed_statement_b64": base64.b64encode(cose).decode()}
    )
    assert reg.status_code == 200
    posted = client.post("/entries", content=cose, headers=_COSE)
    assert posted.status_code == 201
    assert _witness_verify(client, posted.content, anchor).ok
    served = client.get(f"/entries/{reg.json()['entry_hash']}")
    assert served.status_code == 200
    assert served.content == base64.b64decode(reg.json()["receipt_b64"])
    assert client.get(f"/entries/{anchor}").content == posted.content


def test_the_published_policy_names_post_entries(client):
    policy = client.get("/transparency/registration-policy").json()
    registered = policy["receipts"]["entry"]["registered_bytes"]
    assert "exactly as posted" in registered["POST /entries"]
    assert "legacy rule" in registered["POST /entries"]


def test_post_entries_shares_an_enrolled_issuers_rate_budget_with_checkpoints(client):
    key = Ed25519PrivateKey.generate()
    _enroll(client, log_id="entries-budget/v1", pubkey=key.public_key().public_bytes_raw(), rate_limit_per_min=1)
    first = _checkpoint_cose(key, log_id="entries-budget/v1", mmr_size=10, new_peaks=_peaks_for("bu-10"))
    second = _checkpoint_cose(key, log_id="entries-budget/v1", mmr_size=11, new_peaks=_peaks_for("bu-11"))
    assert client.post("/entries", content=first, headers=_COSE).status_code == 201
    size = get_service().get_sth().tree_size
    resp = client.post("/entries", content=second, headers=_COSE)
    assert resp.status_code == 429 and resp.headers["retry-after"]
    assert get_service().get_sth().tree_size == size
    status, _ = _post_checkpoint(client, second)
    assert status == 429


def test_post_entries_signs_the_statements_own_subject(client):
    key = Ed25519PrivateKey.generate()
    cose = _checkpoint_cose(
        key, log_id="entries-sub/v1", mmr_size=10, new_peaks=_peaks_for("su-10"), subject="entries-sub/v1"
    )
    resp = client.post("/entries", content=cose, headers=_COSE)
    assert resp.status_code == 201
    protected = cbor2.loads(cbor2.loads(resp.content).value[0])
    assert protected[15][2] == "entries-sub/v1"


def test_entries_location_follows_x_forwarded_proto(client):
    _key, cose = _statement("loc")
    anchor = hashlib.sha256(cose).hexdigest()
    plain = client.post("/entries", content=cose, headers=_COSE)
    assert plain.headers["location"] == f"http://testserver/entries/{anchor}"
    for route in (
        lambda h: client.post("/entries", content=cose, headers={**_COSE, **h}),
        lambda h: client.get(f"/entries/{anchor}", headers=h),
    ):
        assert route({"X-Forwarded-Proto": "https"}).headers["location"] == f"https://testserver/entries/{anchor}"
        assert route({"X-Forwarded-Proto": "https, http"}).headers["location"] == f"https://testserver/entries/{anchor}"
        # Anything but http or https is ignored.
        assert route({"X-Forwarded-Proto": "javascript"}).headers["location"] == f"http://testserver/entries/{anchor}"


def test_entries_location_over_an_https_origin_and_without_the_query():
    https = TestClient(create_app(), base_url="https://testserver")
    _key, cose = _statement("loc-https")
    anchor = hashlib.sha256(cose).hexdigest()
    want_https, want_http = f"https://testserver/entries/{anchor}", f"http://testserver/entries/{anchor}"
    assert https.post("/entries", content=cose, headers=_COSE).headers["location"] == want_https
    for header, want in ((None, want_https), ("javascript", want_https), ("http", want_http), ("https", want_https)):
        headers = {} if header is None else {"X-Forwarded-Proto": header}
        assert https.get(f"/entries/{anchor}", headers=headers).headers["location"] == want
    # A read with a query is answered with the canonical, query-free Location.
    resp = https.get(f"/entries/{anchor}?alg=Ed25519")
    assert resp.status_code == 200 and resp.headers["location"] == want_https
