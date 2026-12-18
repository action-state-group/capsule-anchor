"""capsule-anchor#201: Receipts signed with ML-DSA.

The rule (Sherlock's ruling on the issue): Ed25519 (-19) is the default; ML-DSA-65 (-49) only on
an explicit ``Receipt-Alg: ML-DSA-65`` request; a CNSA 2.0 checkpoint is always ML-DSA-87 (-50),
and an error, never a different algorithm, when the key for it is not configured. The ML-DSA
Receipt's ``kid`` is the COSE Key Thumbprint of the key (AAC -07 "Cross-algorithm re-anchoring"
and CLL -04 "Key identifier").
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
from pathlib import Path

import cbor2
import pytest
from capsule_anchor.anchoring import router
from capsule_anchor.anchoring.checkpoint_keys import ml_dsa_thumbprint
from capsule_anchor.anchoring.router import configure_submitters
from capsule_anchor.anchoring.scrapi import RETIRED_KEYS_ENV
from capsule_anchor.anchoring.service import AnchorerService
from capsule_anchor.anchoring.store import InMemoryLogStore
from capsule_anchor.anchoring.submitters import SubmitterAllowlist
from capsule_anchor.app import create_app
from capsule_anchor.signing_key import load_mldsa_receipt_keys
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient
from scitt_cose.receipt import verify_receipt

from .pg_isolation import TEST_DATABASE_URL
from .test_checkpoint_cnsa import CASES, _key_header

SEED_65 = "07" * 32
SEED_87 = "08" * 32
ENV_65 = "CAPSULE_ANCHOR_RECEIPT_MLDSA65_KEY"
ENV_87 = "CAPSULE_ANCHOR_RECEIPT_MLDSA87_KEY"
CID = "6d" * 32
ML_DSA_65_SIG, ML_DSA_87_SIG = 3309, 4627

VECTORS = json.loads(
    (Path(__file__).parent / "vectors" / "mldsa-checkpoint-vectors.json").read_text()
)
RFC9964_KIDS = json.loads(
    (Path(__file__).parent / "vectors" / "cll-03-signature-vectors.json").read_text()
)["rfc9964_kids"]


class _Counting:
    """An ML-DSA private key that records each signature it makes."""

    def __init__(self, key, log):
        self._key, self._log = key, log

    def sign(self, message):
        self._log.append(message)
        return self._key.sign(message)


def _opt_in() -> dict[str, str]:
    return {"Receipt-Alg": "ML-DSA-65"}


@pytest.fixture()
def client(monkeypatch):
    monkeypatch.setenv(ENV_65, SEED_65)
    monkeypatch.setenv(ENV_87, SEED_87)
    monkeypatch.setattr(
        router, "_POST_LIMITER", router._SlidingWindowLimiter(max_calls=1000, window_s=60.0)
    )
    yield TestClient(create_app())
    configure_submitters(SubmitterAllowlist.from_list([]))


@pytest.fixture()
def client_without_keys():
    return TestClient(create_app())


def _decode(receipt: bytes) -> tuple[dict, bytes]:
    tag = cbor2.loads(receipt)
    protected = cbor2.loads(tag.value[0])
    return protected, tag.value[3]


def _alg(receipt_b64_or_bytes) -> int:
    receipt = (
        base64.b64decode(receipt_b64_or_bytes)
        if isinstance(receipt_b64_or_bytes, str)
        else receipt_b64_or_bytes
    )
    return _decode(receipt)[0][1]


def _pem(public_key: bytes, alg: int) -> bytes:
    cls = mldsa.MLDSA65PublicKey if alg == -49 else mldsa.MLDSA87PublicKey
    return cls.from_public_bytes(public_key).public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
    )


def _witness_ed25519_pem(client) -> bytes:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    hexkey = client.get("/anchor/authority-pubkey").json()["pubkey_hex"]
    return Ed25519PublicKey.from_public_bytes(bytes.fromhex(hexkey)).public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
    )


def _receipt_key(client, kid: bytes) -> dict:
    keys = cbor2.loads(client.get("/.well-known/scitt-keys").content)
    return next(k for k in keys if k[2] == kid)


# --- the keys ------------------------------------------------------------------------------


def test_the_loaded_key_kid_is_the_rfc9964_appendix_a_thumbprint():
    keys = load_mldsa_receipt_keys({ENV_65: "00" * 32})
    expected = next(k for k in RFC9964_KIDS if k["alg"] == -49)
    assert keys[-49].kid.hex() == expected["kid"]


def test_the_cnsa_key_kid_is_the_sha384_thumbprint():
    key = load_mldsa_receipt_keys({ENV_87: SEED_87})[-50]
    assert len(key.kid) == 48
    # Computed here from RFC 9679's rule, not by the function the witness uses.
    cose_key = cbor2.dumps({1: 7, 3: -50, -1: key.public_key}, canonical=True)
    assert key.kid == hashlib.sha384(cose_key).digest()
    # And that rule, with SHA-256, gives the RFC 9964 Appendix A kid for the all-zero seed.
    zero = load_mldsa_receipt_keys({ENV_87: "00" * 32})[-50]
    appendix_a = next(k for k in RFC9964_KIDS if k["alg"] == -50)
    assert hashlib.sha256(cbor2.dumps({1: 7, 3: -50, -1: zero.public_key}, canonical=True)).hexdigest() == appendix_a["kid"]


def test_the_go_signers_vector_key_has_the_same_kid_as_ours():
    vec = next(v for v in VECTORS if v["alg"] == -49)
    assert vec["seed_hex"] == SEED_65
    ours = load_mldsa_receipt_keys({ENV_65: vec["seed_hex"]})[-49]
    assert ours.public_key.hex() == vec["public_key_hex"]
    assert ours.kid.hex() == vec["kid_hex"]


def test_a_malformed_seed_fails_startup():
    with pytest.raises(ValueError):
        load_mldsa_receipt_keys({ENV_65: "ab" * 31})


def test_no_key_configured_loads_none():
    assert load_mldsa_receipt_keys({}) == {}


def test_a_key_file_is_read(tmp_path):
    f = tmp_path / "seed"
    f.write_text(SEED_65 + "\n")
    assert -49 in load_mldsa_receipt_keys({"CAPSULE_ANCHOR_RECEIPT_MLDSA65_KEY_FILE": str(f)})


# --- default and opt-in ---------------------------------------------------------------------


def test_the_default_receipt_is_still_ed25519_and_verifies(client):
    reg = client.post("/register", json={"capsule_id": CID}).json()
    assert _alg(reg["receipt_b64"]) == -19
    assert verify_receipt(
        base64.b64decode(reg["receipt_b64"]),
        leaf_entry_hex=reg["entry_hash"],
        log_public_key_pem=_witness_ed25519_pem(client),
    ).ok


def test_ed25519_named_explicitly_is_the_default(client):
    reg = client.post("/register", json={"capsule_id": CID}, headers={"Receipt-Alg": "Ed25519"}).json()
    assert _alg(reg["receipt_b64"]) == -19


def test_opt_in_gets_an_ml_dsa_65_receipt_with_the_thumbprint_kid(client):
    resp = client.post("/register", json={"capsule_id": CID}, headers=_opt_in())
    assert resp.status_code == 200, resp.text
    receipt = base64.b64decode(resp.json()["receipt_b64"])
    protected, signature = _decode(receipt)
    key = load_mldsa_receipt_keys({ENV_65: SEED_65})[-49]
    assert protected[1] == -49
    assert protected[4] == key.kid  # the protected kid, a raw 32-byte thumbprint
    assert len(protected[4]) == 32
    assert len(signature) == ML_DSA_65_SIG
    # Checked by the open verifier, which knows nothing of this witness.
    assert verify_receipt(
        receipt,
        leaf_entry_hex=resp.json()["entry_hash"],
        log_public_key_pem=_pem(key.public_key, -49),
    ).ok


def test_the_tampered_ml_dsa_receipt_does_not_verify(client):
    resp = client.post("/register", json={"capsule_id": CID}, headers=_opt_in()).json()
    key = load_mldsa_receipt_keys({ENV_65: SEED_65})[-49]
    tag = cbor2.loads(base64.b64decode(resp["receipt_b64"]))
    sig = bytearray(tag.value[3])
    sig[0] ^= 1
    tampered = cbor2.CBORTag(18, [*tag.value[:3], bytes(sig)])
    assert not verify_receipt(
        cbor2.dumps(tampered), leaf_entry_hex=resp["entry_hash"], log_public_key_pem=_pem(key.public_key, -49)
    ).ok


@pytest.mark.parametrize("value", ["ML-DSA-87", "ml-dsa-65", "RS256", ""])
def test_any_other_algorithm_is_400_and_registers_nothing(client, value):
    resp = client.post("/register", json={"capsule_id": CID}, headers={"Receipt-Alg": value})
    assert resp.status_code == 400
    assert client.get("/v1/inclusion/" + CID).status_code == 404


def test_opt_in_without_a_key_is_501_never_an_ed25519_receipt(client_without_keys):
    c = client_without_keys
    resp = c.post("/register", json={"capsule_id": CID}, headers=_opt_in())
    assert resp.status_code == 501
    assert "ML-DSA-65" in resp.json()["detail"]
    assert c.get("/v1/inclusion/" + CID).status_code == 404  # nothing was registered


def test_the_other_endpoints_take_the_opt_in_too(client):
    d = client.post("/v1/digest", json={"capsule_id": "01" * 32}, headers=_opt_in()).json()
    assert _alg(d["receipt_b64"]) == -49
    stmt = base64.b64encode(bytes.fromhex("02" * 32)).decode()
    t = client.post(
        "/transparency/register-statement", json={"signed_statement_b64": stmt}, headers=_opt_in()
    ).json()
    assert _alg(t["receipt_b64"]) == -49


# --- records already registered ---------------------------------------------------------------


def test_opting_in_on_a_registered_record_returns_a_new_ml_dsa_receipt(client):
    first = client.post("/register", json={"capsule_id": CID}).json()
    again = client.post("/register", json={"capsule_id": CID}, headers=_opt_in()).json()
    assert _alg(first["receipt_b64"]) == -19
    assert _alg(again["receipt_b64"]) == -49
    # The same leaf, no second entry.
    assert (again["entry_hash"], again["leaf_index"], again["tree_size"]) == (
        first["entry_hash"], first["leaf_index"], first["tree_size"],
    )
    assert len(client.get("/anchor/transparency-log").json()) == 1
    # The new Receipt names the same registration time as the first.
    claims = lambda r: _decode(base64.b64decode(r))[0][15]  # noqa: E731
    assert claims(again["receipt_b64"])[6] == claims(first["receipt_b64"])[6]


def test_the_old_ed25519_receipt_stays_available_and_verifies(client):
    first = client.post("/register", json={"capsule_id": CID}).json()
    client.post("/register", json={"capsule_id": CID}, headers=_opt_in())
    served = client.get(f"/entries/{first['entry_hash']}")
    assert served.status_code == 200
    assert served.content == base64.b64decode(first["receipt_b64"])  # bytes unchanged
    assert verify_receipt(
        served.content,
        leaf_entry_hex=first["entry_hash"],
        log_public_key_pem=_witness_ed25519_pem(client),
    ).ok
    # And a plain resubmission still answers with it.
    assert client.post("/register", json={"capsule_id": CID}).json()["receipt_b64"] == first["receipt_b64"]


def test_the_ml_dsa_receipt_is_stable_and_readable(client):
    first = client.post("/register", json={"capsule_id": CID}).json()
    a = client.post("/register", json={"capsule_id": CID}, headers=_opt_in()).json()
    b = client.post("/register", json={"capsule_id": CID}, headers=_opt_in()).json()
    assert a["receipt_b64"] == b["receipt_b64"]  # ML-DSA signs afresh each time: these are stored bytes
    got = client.get(f"/entries/{first['entry_hash']}", params={"alg": "ML-DSA-65"})
    assert got.status_code == 200
    assert got.content == base64.b64decode(a["receipt_b64"])
    assert client.get(f"/entries/{first['entry_hash']}", params={"alg": "RS256"}).status_code == 400


def test_an_ml_dsa_receipt_is_404_where_none_was_issued(client):
    first = client.post("/register", json={"capsule_id": CID}).json()
    assert client.get(f"/entries/{first['entry_hash']}", params={"alg": "ML-DSA-65"}).status_code == 404


def test_the_first_registration_with_opt_in_also_keeps_the_ed25519_receipt(client):
    reg = client.post("/register", json={"capsule_id": CID}, headers=_opt_in()).json()
    assert _alg(reg["receipt_b64"]) == -49
    default = client.post("/register", json={"capsule_id": CID}).json()
    assert _alg(default["receipt_b64"]) == -19
    assert default["leaf_index"] == reg["leaf_index"]
    served = client.get(f"/entries/{reg['entry_hash']}")
    assert served.content == base64.b64decode(default["receipt_b64"])


def test_concurrent_opt_ins_issue_one_receipt():
    key = load_mldsa_receipt_keys({ENV_65: SEED_65})
    signed = []
    real = key[-49].private_key
    key[-49] = dataclasses.replace(key[-49], private_key=_Counting(real, signed))
    svc = AnchorerService(store=InMemoryLogStore(), mldsa_receipt_keys=key)
    stmt = bytes.fromhex("0a" * 32)
    svc.register_signed_statement_full(stmt)
    import concurrent.futures as cf

    with cf.ThreadPoolExecutor(8) as pool:
        got = list(pool.map(lambda _: svc.register_signed_statement_full(stmt, receipt_alg=-49), range(16)))
    assert len({r.receipt for r in got}) == 1
    assert {r.leaf_index for r in got} == {0}
    assert len(signed) == 1  # signed once, not once per request


def test_the_rule_in_the_service():
    svc = AnchorerService(store=InMemoryLogStore())
    from capsule_anchor.anchoring.service import ReceiptAlgError, ReceiptKeyUnavailableError

    with pytest.raises(ReceiptKeyUnavailableError):
        svc.register_signed_statement_full(bytes.fromhex("0b" * 32), receipt_alg=-49)
    with pytest.raises(ReceiptAlgError):
        svc.register_signed_statement_full(bytes.fromhex("0b" * 32), receipt_alg=-50)
    with pytest.raises(ReceiptAlgError):
        svc.register_signed_statement_full(bytes.fromhex("0b" * 32), receipt_alg=-8)


def test_alt_receipts_are_pruned_with_their_entry(tmp_path):
    from datetime import UTC, datetime, timedelta

    from capsule_anchor.anchoring.store import SqliteLogStore

    keys = load_mldsa_receipt_keys({ENV_65: SEED_65})
    for store in (InMemoryLogStore(), SqliteLogStore(str(tmp_path / "ct.db"))):
        svc = AnchorerService(store=store, mldsa_receipt_keys=keys)
        reg = svc.register_signed_statement_full(bytes.fromhex("0c" * 32), receipt_alg=-49)
        assert store.get_alt_receipt(reg.entry_hash, -49) is not None
        store.prune_statements_older_than(datetime.now(UTC) + timedelta(days=1))
        assert store.get_statement(reg.entry_hash) is None
        assert store.get_alt_receipt(reg.entry_hash, -49) is None


def test_the_alt_receipt_survives_a_reopened_store(tmp_path):
    from capsule_anchor.anchoring.store import SqliteLogStore

    keys = load_mldsa_receipt_keys({ENV_65: SEED_65})
    path = str(tmp_path / "ct.db")
    svc = AnchorerService(store=SqliteLogStore(path), mldsa_receipt_keys=keys)
    reg = svc.register_signed_statement_full(bytes.fromhex("0d" * 32), receipt_alg=-49)
    again = AnchorerService(store=SqliteLogStore(path), mldsa_receipt_keys=keys)
    assert again.get_public_receipt(reg.entry_hash, -49)[0] == reg.receipt
    assert again.register_signed_statement_full(bytes.fromhex("0d" * 32), receipt_alg=-49).receipt == reg.receipt


# --- the key set ------------------------------------------------------------------------------


def test_the_key_set_serves_the_ml_dsa_key_as_an_akp_cose_key(client):
    key = load_mldsa_receipt_keys({ENV_65: SEED_65})[-49]
    entry = _receipt_key(client, key.kid)
    assert entry == {1: 7, 2: key.kid, 3: -49, -1: key.public_key}
    # By its kid, as base64url of the raw bytes.
    kid_url = base64.urlsafe_b64encode(key.kid).rstrip(b"=").decode()
    one = client.get(f"/.well-known/scitt-keys/{kid_url}")
    assert one.status_code == 200
    assert cbor2.loads(one.content) == entry


def test_the_key_set_still_has_the_ed25519_key_without_an_alg(client):
    keys = cbor2.loads(client.get("/.well-known/scitt-keys").content)
    ed = [k for k in keys if k[1] == 1]
    assert len(ed) == 1 and 3 not in ed[0]
    assert {k[3] for k in keys if k[1] == 7} == {-49, -50}


def test_without_ml_dsa_keys_the_key_set_is_unchanged(client_without_keys):
    keys = cbor2.loads(client_without_keys.get("/.well-known/scitt-keys").content)
    assert [k[1] for k in keys] == [1]


def test_a_retired_ml_dsa_key_is_listed(monkeypatch, tmp_path):
    key = load_mldsa_receipt_keys({ENV_65: "09" * 32})[-49]
    path = tmp_path / "retired.json"
    path.write_text(
        json.dumps(
            [{"alg": -49, "kid_hex": key.kid.hex(), "public_key_hex": key.public_key.hex()}]
        )
    )
    monkeypatch.setenv(RETIRED_KEYS_ENV, str(path))
    monkeypatch.setenv(ENV_65, SEED_65)
    c = TestClient(create_app())
    assert _receipt_key(c, key.kid)[-1] == key.public_key


def test_a_malformed_retired_ml_dsa_entry_fails_startup(monkeypatch, tmp_path):
    path = tmp_path / "retired.json"
    path.write_text(json.dumps([{"alg": -49, "kid_hex": "aa", "public_key_hex": "bb"}]))
    monkeypatch.setenv(RETIRED_KEYS_ENV, str(path))
    with pytest.raises(ValueError):
        create_app()


# --- a withdrawn ML-DSA key --------------------------------------------------------------------


def test_a_withdrawn_ml_dsa_key_is_re_signed_under_the_current_key(monkeypatch, tmp_path):
    old = load_mldsa_receipt_keys({ENV_65: SEED_65})[-49]
    monkeypatch.setenv(ENV_65, SEED_65)
    c = TestClient(create_app())
    reg = c.post("/register", json={"capsule_id": CID}, headers=_opt_in()).json()
    original = base64.b64decode(reg["receipt_b64"])
    # Rotate: a new current key, the old one listed as withdrawn.
    path = tmp_path / "retired.json"
    path.write_text(
        json.dumps(
            [
                {
                    "alg": -49,
                    "kid_hex": old.kid.hex(),
                    "public_key_hex": old.public_key.hex(),
                    "withdrawn": True,
                }
            ]
        )
    )
    monkeypatch.setenv(RETIRED_KEYS_ENV, str(path))
    monkeypatch.setenv(ENV_65, "0a" * 32)
    new = load_mldsa_receipt_keys({ENV_65: "0a" * 32})[-49]
    svc = router.get_service()
    # Same store, new process: the app is rebuilt around the stored rows.
    c2 = TestClient(create_app())
    svc2 = router.get_service()
    svc2._store = svc._store  # noqa: SLF001 - an in-memory store is the only state to carry over
    svc2._tree = svc._tree  # noqa: SLF001
    served = c2.get(f"/entries/{reg['entry_hash']}", params={"alg": "ML-DSA-65"})
    assert served.status_code == 200
    protected, _sig = _decode(served.content)
    assert protected[4] == new.kid != old.kid
    assert verify_receipt(
        served.content, leaf_entry_hex=reg["entry_hash"], log_public_key_pem=_pem(new.public_key, -49)
    ).ok
    assert original != served.content


# --- CNSA 2.0 checkpoints ---------------------------------------------------------------------


def _cnsa(client, name="cp1", headers=None):
    pub = bytes.fromhex(CASES[f"cnsa2-ml-dsa-87-{name}"]["key"]["pub"])
    cose = bytes.fromhex(CASES[f"cnsa2-ml-dsa-87-{name}"]["cose_hex"])
    return client.post("/checkpoints", content=cose, headers={**_key_header(pub), **(headers or {})})


def test_a_cnsa_checkpoint_always_gets_an_ml_dsa_87_receipt(client):
    resp = _cnsa(client)
    assert resp.status_code == 200, resp.text
    receipt = base64.b64decode(resp.json()["receipt_b64"])
    protected, signature = _decode(receipt)
    key = load_mldsa_receipt_keys({ENV_87: SEED_87})[-50]
    assert protected[1] == -50
    assert protected[4] == key.kid and len(key.kid) == 48
    assert len(signature) == ML_DSA_87_SIG
    assert verify_receipt(
        receipt, leaf_entry_hex=resp.json()["entry_hash"], log_public_key_pem=_pem(key.public_key, -50)
    ).ok


def test_a_cnsa_resubmission_returns_the_stored_ml_dsa_87_receipt(client):
    first = _cnsa(client).json()
    again = _cnsa(client).json()
    assert again["receipt_b64"] == first["receipt_b64"]
    assert _alg(again["receipt_b64"]) == -50


def test_a_cnsa_checkpoint_without_an_ml_dsa_87_key_is_501_and_registers_nothing(client_without_keys):
    c = client_without_keys
    resp = _cnsa(c)
    assert resp.status_code == 501
    assert "ML-DSA-87" in resp.json()["detail"]
    assert c.get("/anchor/transparency-log").json() == []


def test_a_cnsa_checkpoint_is_not_downgraded_with_only_an_ml_dsa_65_key(monkeypatch):
    monkeypatch.setenv(ENV_65, SEED_65)
    c = TestClient(create_app())
    assert _cnsa(c).status_code == 501


def test_the_receipt_alg_header_is_not_taken_on_checkpoints(client):
    assert _cnsa(client, headers=_opt_in()).status_code == 400
    assert _cnsa(client, headers={"Receipt-Alg": "ML-DSA-87"}).status_code == 400
    assert client.get("/anchor/transparency-log").json() == []


def test_a_cnsa_service_call_refuses_an_ml_dsa_65_request(client):
    from capsule_anchor.anchoring.service import ReceiptAlgError

    svc = router.get_service()
    cp = {"key_alg": -50, "key_id": "ab" * 48}
    with pytest.raises(ReceiptAlgError):
        svc.register_signed_statement_full(bytes.fromhex("0e" * 32), checkpoint_continuity=cp, receipt_alg=-49)


# --- the published policy matches what the witness issues ----------------------------------------


def test_the_registration_policy_describes_the_ml_dsa_receipts_it_issues(client):
    policy = client.get("/transparency/registration-policy").json()["receipts"]
    listed = {k["alg"]: k for k in policy["key"]["ml_dsa"]}
    assert set(listed) == {-49, -50}
    reg = client.post("/register", json={"capsule_id": CID}, headers=_opt_in()).json()
    protected, signature = _decode(base64.b64decode(reg["receipt_b64"]))
    assert protected[4].hex() == listed[-49]["kid_hex"]
    assert protected[1] in (-49, -50) and "-49" in policy["protected_header"]["alg"]
    assert policy["ml_dsa"]["default"].startswith("Ed25519")
    assert str(len(signature)) in policy["ml_dsa"]["signature"]
    cnsa = _decode(base64.b64decode(_cnsa(client).json()["receipt_b64"]))[0]
    assert cnsa[4].hex() == listed[-50]["kid_hex"]


def test_the_registration_policy_lists_no_ml_dsa_key_without_one(client_without_keys):
    policy = client_without_keys.get("/transparency/registration-policy").json()["receipts"]
    assert policy["key"]["ml_dsa"] == []


# --- review fixes ------------------------------------------------------------------------------


@pytest.mark.skipif(TEST_DATABASE_URL is not None, reason="swaps stored rows through the in-memory store's dicts")
def test_a_cnsa_checkpoint_registered_with_an_ed25519_receipt_is_answered_with_ml_dsa_87(client):
    """One registered before this witness signed CNSA 2.0 Receipts: its stored Receipt is Ed25519."""
    first = _cnsa(client).json()
    svc = router.get_service()
    stored, leaf, size = svc._store.get_statement(next(iter(svc._store._statements)))  # noqa: SLF001
    old = svc._resign_receipt(first["entry_hash"], stored, leaf, size, -19)  # noqa: SLF001
    svc._store._statements[next(iter(svc._store._statements))] = (old, leaf, size)  # noqa: SLF001
    svc._store._alt_receipts.clear()  # noqa: SLF001
    assert _alg(old) == -19
    again = _cnsa(client).json()
    assert _alg(again["receipt_b64"]) == -50
    assert _cnsa(client).json()["receipt_b64"] == again["receipt_b64"]


@pytest.mark.skipif(TEST_DATABASE_URL is not None, reason="swaps stored rows through the in-memory store's dicts")
def test_a_cnsa_resubmission_without_the_key_is_refused_not_answered_with_ed25519(monkeypatch):
    monkeypatch.setenv(ENV_87, SEED_87)
    c = TestClient(create_app())
    _cnsa(c)
    svc = router.get_service()
    key = next(iter(svc._store._statements))  # noqa: SLF001
    stored, leaf, size = svc._store.get_statement(key)  # noqa: SLF001
    svc._store._statements[key] = (svc._resign_receipt(  # noqa: SLF001
        svc._store.get_checkpoint_statement(next(iter(svc._store._checkpoint_statements)))["entry_hash"],  # noqa: SLF001
        stored, leaf, size, -19), leaf, size)
    svc._mldsa_keys.clear()  # noqa: SLF001 - the operator removed the key
    assert _cnsa(c).status_code == 501


def test_an_alternative_is_not_stored_for_a_receipt_that_is_gone(tmp_path):
    from capsule_anchor.anchoring.store import SqliteLogStore

    for store in (InMemoryLogStore(), SqliteLogStore(str(tmp_path / "gone.db"))):
        assert store.put_alt_receipt("ab" * 32, -49, b"x") is None
        assert store.get_alt_receipt("ab" * 32, -49) is None


def test_a_rolled_back_section_leaves_no_alternative():
    store = InMemoryLogStore()
    keys = load_mldsa_receipt_keys({ENV_65: SEED_65})
    svc = AnchorerService(store=store, mldsa_receipt_keys=keys)
    stmt = bytes.fromhex("0f" * 32)
    svc.register_signed_statement_full(stmt)
    with pytest.raises(RuntimeError), store.writer_lock():
        svc.register_signed_statement_full(stmt, receipt_alg=-49)
        raise RuntimeError("the section fails after the alternative was written")
    assert store._alt_receipts == {}  # noqa: SLF001
    assert _alg(svc.register_signed_statement_full(stmt, receipt_alg=-49).receipt) == -49


def test_a_legacy_receipt_without_a_sub_gets_the_entry_hash_in_its_ml_dsa_receipt():
    from capsule_anchor.anchoring.service import build_cose_receipt

    keys = load_mldsa_receipt_keys({ENV_65: SEED_65})
    svc = AnchorerService(store=InMemoryLogStore(), mldsa_receipt_keys=keys)
    reg = svc.register_signed_statement_full(bytes.fromhex("10" * 32))
    proof = svc.inclusion_proof_ct(reg.leaf_index, reg.tree_size)
    bare = build_cose_receipt(  # a Receipt issued before capsule-anchor#104: no iss, sub or kid
        tree_size=reg.tree_size, leaf_index=reg.leaf_index,
        audit_path=[bytes.fromhex(h) for h in proof.audit_path], root=bytes.fromhex(proof.root_hash),
        sign=svc._signer_for(-19)[0], iat=1,  # noqa: SLF001
    )
    svc._store._statements[reg.entry_hash] = (bare, reg.leaf_index, reg.tree_size)  # noqa: SLF001
    alt = svc.register_signed_statement_full(bytes.fromhex("10" * 32), receipt_alg=-49).receipt
    assert _decode(alt)[0][15][2] == reg.entry_hash
    assert 2 not in _decode(bare)[0][15]


def test_a_retired_ml_dsa_entry_must_name_the_keys_thumbprint(monkeypatch, tmp_path):
    key = load_mldsa_receipt_keys({ENV_65: "09" * 32})[-49]
    wrong = bytes([key.kid[0] ^ 1]) + key.kid[1:]  # one byte off, the right length
    path = tmp_path / "retired.json"
    path.write_text(json.dumps([{"alg": -49, "kid_hex": wrong.hex(), "public_key_hex": key.public_key.hex()}]))
    monkeypatch.setenv(RETIRED_KEYS_ENV, str(path))
    with pytest.raises(ValueError, match="Thumbprint"):
        create_app()


def test_an_empty_key_file_fails_startup(tmp_path):
    f = tmp_path / "seed"
    f.write_text("\n")
    with pytest.raises(ValueError, match="empty"):
        load_mldsa_receipt_keys({"CAPSULE_ANCHOR_RECEIPT_MLDSA65_KEY_FILE": str(f)})


def test_a_retired_ml_dsa_65_entry_with_the_sha384_thumbprint_is_refused(monkeypatch, tmp_path):
    key = load_mldsa_receipt_keys({ENV_65: "09" * 32})[-49]
    path = tmp_path / "retired.json"
    path.write_text(json.dumps([{
        "alg": -49,
        "kid_hex": ml_dsa_thumbprint(-49, key.public_key, "sha384").hex(),
        "public_key_hex": key.public_key.hex(),
    }]))
    monkeypatch.setenv(RETIRED_KEYS_ENV, str(path))
    with pytest.raises(ValueError, match="Thumbprint"):
        create_app()


# --- POST /entries (capsule-anchor#207) for a CNSA 2.0 checkpoint -------------------------------


def _cnsa_entry(client):
    pub = bytes.fromhex(CASES["cnsa2-ml-dsa-87-cp1"]["key"]["pub"])
    cose = bytes.fromhex(CASES["cnsa2-ml-dsa-87-cp1"]["cose_hex"])
    return cose, client.post("/entries", content=cose, headers={"Content-Type": "application/cose", **_key_header(pub)})


def test_post_entries_gives_a_cnsa_checkpoint_an_ml_dsa_87_receipt_over_its_anchor(client):
    cose, resp = _cnsa_entry(client)
    assert resp.status_code == 201, resp.text
    protected, _sig = _decode(resp.content)
    key = load_mldsa_receipt_keys({ENV_87: SEED_87})[-50]
    assert protected[1] == -50 and protected[4] == key.kid
    anchor = hashlib.sha256(cose).hexdigest()
    assert verify_receipt(resp.content, leaf_entry_hex=anchor, log_public_key_pem=_pem(key.public_key, -50)).ok
    # The signed sub is the statement's own CWT subject (RFC 9943 Section 6), not the entry hash.
    assert protected[15][2] != anchor


def test_post_entries_for_a_cnsa_checkpoint_without_the_key_is_501_and_registers_nothing(client_without_keys):
    cose, resp = _cnsa_entry(client_without_keys)
    assert resp.status_code == 501
    assert client_without_keys.get(f"/entries/{hashlib.sha256(cose).hexdigest()}").status_code == 404
    assert client_without_keys.get("/anchor/transparency-log").json() == []


def test_a_cnsa_entry_is_not_served_as_an_ed25519_receipt(client):
    cose, resp = _cnsa_entry(client)
    anchor = hashlib.sha256(cose).hexdigest()
    assert client.get(f"/entries/{anchor}").content == resp.content
    assert client.get(f"/entries/{anchor}?alg=Ed25519").status_code == 404
