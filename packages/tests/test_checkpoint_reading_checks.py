"""``CAPSULE_ANCHOR_CHECKPOINT_CHECKS``: the claim-level checks on a COSE checkpoint,
counted only (the default) or refusing."""
from __future__ import annotations

import base64

import cbor2
import pytest
from capsule_anchor.anchoring.router import configure_submitters, get_service
from capsule_anchor.anchoring.submitters import SubmitterAllowlist
from capsule_anchor.app import create_app
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from scitt_cose import build_signed_statement

_CONTENT_TYPE = "application/cll-checkpoint+cbor"
_CONTINUITY = -65538
_PEAK = b"\x11" * 32


def _client(monkeypatch, setting: str | None) -> TestClient:
    if setting is None:
        monkeypatch.delenv("CAPSULE_ANCHOR_CHECKPOINT_CHECKS", raising=False)
    else:
        monkeypatch.setenv("CAPSULE_ANCHOR_CHECKPOINT_CHECKS", setting)
    return TestClient(create_app())


def _claims(current: bool = False, **changes) -> dict:
    """A first checkpoint of a one-leaf log, in the -01 form unless ``current``."""
    claims = {
        "kind": "cll-checkpoint",
        "log_size": 1,
        "prev_size": 0,
        "commitment": _PEAK if current else cbor2.dumps([_PEAK], canonical=True),
        "prev_commitment": b"",
        "issued_at": "2026-12-01T00:00:00Z",
    }
    claims.update(changes)
    return claims


def _enc(claims: dict) -> bytes:
    return cbor2.dumps(claims, canonical=True)


def _swap_log_size(encoded: bytes) -> bytes:
    good = _enc(_claims())
    old = cbor2.dumps("log_size") + b"\x01"
    assert good.count(old) == 1
    return good.replace(old, cbor2.dumps("log_size") + encoded)


def _statement(
    key: Ed25519PrivateKey,
    log_id: str,
    payload: bytes,
    *,
    alg: str = "EdDSA",
    kid: bytes | None = None,
    subject: str | None = None,
    content_type: str | None = _CONTENT_TYPE,
) -> bytes:
    pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return build_signed_statement(
        payload,
        alg=alg,
        private_key_pem=pem,
        issuer=log_id,
        subject=subject or f"{log_id}#1",
        content_type=content_type,
        kid=key.public_key().public_bytes_raw() if kid is None else kid,
    )


def _post(client: TestClient, statement: bytes, path: str = "/checkpoints"):
    content_type = "application/cose" if path == "/entries" else _CONTENT_TYPE
    return client.post(path, content=statement, headers={"Content-Type": content_type})


def _continuity(body: dict):
    receipt = cbor2.loads(base64.b64decode(body["receipt_b64"]))
    return cbor2.loads(receipt.value[0]).get(_CONTINUITY)


_GOOD = _enc(_claims())


def _bignum_in_unknown_claim() -> bytes:
    """A small integer written as a bignum (tag 2), under a claim no reader names."""
    encoded = _enc({**_claims(), "x": 0})
    old = cbor2.dumps("x") + b"\x00"
    assert encoded.count(old) == 1
    return encoded.replace(old, cbor2.dumps("x") + b"\xc2\x41\x01")

_REFUSED = {
    "issued-at": _enc(_claims(issued_at="yesterday")),
    "issued-at-current-form": _enc(_claims(current=True, issued_at="yesterday")),
    "bignum": _swap_log_size(b"\xc2\x41\x01"),
    "bignum-in-unknown-claim": _bignum_in_unknown_claim(),
    "non-shortest": _swap_log_size(b"\x18\x01"),
    "indefinite": b"\xbf" + _GOOD[1:] + b"\xff",
    "repeated-claim": bytes([_GOOD[0] + 1]) + _GOOD[1:] + cbor2.dumps("log_size") + b"\x01",
    "claim-name-not-text": _enc({**_claims(), 7: 1}),
}


@pytest.mark.parametrize("name", sorted(_REFUSED))
@pytest.mark.parametrize("path", ["/checkpoints", "/entries"])
def test_refuse_refuses_on_both_checkpoint_routes(monkeypatch, name, path):
    client = _client(monkeypatch, "refuse")
    resp = _post(client, _statement(Ed25519PrivateKey.generate(), "log-r", _REFUSED[name]), path)
    assert resp.status_code == 400, resp.content


@pytest.mark.parametrize("name", sorted(_REFUSED))
def test_count_registers_as_before_and_tallies_per_log(monkeypatch, caplog, name):
    client = _client(monkeypatch, None)
    resp = _post(client, _statement(Ed25519PrivateKey.generate(), "log-c", _REFUSED[name]))
    assert resp.status_code == 200, resp.content
    assert _continuity(resp.json())[0] == 0
    assert resp.json()["continuity_reason"] is None
    assert get_service().checkpoint_checks_tally == {("log-c", "would-refuse"): 1}
    assert "would-refuse log_id='log-c'" in caplog.text


@pytest.mark.parametrize("current", [False, True])
@pytest.mark.parametrize("setting", ["count", "refuse"])
def test_a_well_formed_checkpoint_of_either_form_is_untouched(monkeypatch, setting, current):
    client = _client(monkeypatch, setting)
    resp = _post(client, _statement(Ed25519PrivateKey.generate(), "log-g", _enc(_claims(current))))
    assert resp.status_code == 200, resp.content
    assert _continuity(resp.json())[0] == 0
    assert resp.json()["continuity_reason"] is None
    assert get_service().checkpoint_checks_tally == {}


def test_key_order_is_registered_without_continuity_and_moves_no_state(monkeypatch):
    client = _client(monkeypatch, "refuse")
    key = Ed25519PrivateKey.generate()
    out_of_order = cbor2.dumps(_claims())
    assert out_of_order != _GOOD
    resp = _post(client, _statement(key, "log-o", out_of_order))
    assert resp.status_code == 200, resp.content
    body = resp.json()
    assert _continuity(body) is None
    assert body["continuity_grade"] == "registered"
    # No state was taken from it: the next one in order is the log's first.
    after = _post(client, _statement(key, "log-o", _GOOD))
    assert after.json()["continuity_grade"] == "first-seen"
    assert _continuity(after.json())[0] == 0
    again = _post(client, _statement(key, "log-o", out_of_order))
    first_reason = "claims out of order, or no consistency_proof for a log already held"
    assert body["continuity_reason"] == first_reason
    assert again.json()["continuity_reason"] == first_reason
    get_service().checkpoint_checks = "count"
    later = _post(client, _statement(key, "log-o", out_of_order))
    assert later.json()["continuity_reason"] == first_reason


@pytest.mark.parametrize(("path", "status"), [("/checkpoints", 200), ("/entries", 201)])
def test_a_registration_that_rolls_back_is_not_counted(monkeypatch, path, status):
    client = _client(monkeypatch, "count")
    statement = _statement(Ed25519PrivateKey.generate(), "log-b", _REFUSED["issued-at"])
    service = get_service()
    real = service._sign_and_persist_sth
    calls = []

    def fail_once():
        if not calls:
            calls.append(1)
            raise RuntimeError("injected")
        real()

    monkeypatch.setattr(service, "_sign_and_persist_sth", fail_once)
    with pytest.raises(RuntimeError, match="injected"):
        _post(client, statement, path)
    assert service.checkpoint_checks_tally == {}
    assert _post(client, statement, path).status_code == status
    assert service.checkpoint_checks_tally == {("log-b", "would-refuse"): 1}


@pytest.mark.parametrize("setting", ["count", "refuse"])
def test_key_order_changes_no_existing_refusal(monkeypatch, setting):
    client = _client(monkeypatch, setting)
    key = Ed25519PrivateKey.generate()
    assert _post(client, _statement(key, "log-f", _GOOD, subject="log-f")).status_code == 200
    peaks = cbor2.dumps([b"\x22" * 32], canonical=True)
    grown = _claims(log_size=3, prev_size=1, prev_commitment=peaks)
    assert cbor2.dumps(grown) != _enc(grown)
    # Under the default proof policy, growth without a proof is refused in either order.
    for payload in (_enc(grown), cbor2.dumps(grown)):
        assert _post(client, _statement(key, "log-f", payload, subject="log-f")).status_code == 409
    assert get_service().checkpoint_checks_tally == {}


def test_count_tallies_nothing_for_what_would_not_change(monkeypatch):
    client = _client(monkeypatch, "count")
    key = Ed25519PrivateKey.generate()
    statement = _statement(key, "log-t", cbor2.dumps(_claims()))
    assert _post(client, statement, "/entries").status_code == 201
    assert get_service().checkpoint_checks_tally == {}
    bad = _statement(key, "log-t", _REFUSED["issued-at"])
    assert _post(client, bad, "/entries").status_code == 201
    assert _post(client, bad, "/entries").status_code == 201
    assert get_service().checkpoint_checks_tally == {("log-t", "would-refuse"): 1}


def test_count_tallies_key_order_apart_and_keeps_continuity(monkeypatch):
    client = _client(monkeypatch, "count")
    resp = _post(client, _statement(Ed25519PrivateKey.generate(), "log-o", cbor2.dumps(_claims())))
    assert resp.status_code == 200, resp.content
    assert _continuity(resp.json())[0] == 0
    assert get_service().checkpoint_checks_tally == {("log-o", "would-lose-continuity"): 1}


@pytest.mark.parametrize(("setting", "status"), [("count", 200), ("refuse", 401)])
def test_an_enrolled_logs_kid_under_eddsa(monkeypatch, setting, status):
    client = _client(monkeypatch, setting)
    key = Ed25519PrivateKey.generate()
    configure_submitters(
        SubmitterAllowlist.from_list(
            [
                {
                    "log_id": "log-e",
                    "pubkey_hex": key.public_key().public_bytes_raw().hex(),
                    "accumulator": "foreign",
                    "rate_limit_per_min": 60,
                    "wire_form": "cose",
                }
            ]
        )
    )
    resp = _post(client, _statement(key, "log-e", _GOOD, kid=bytes(32)))
    assert resp.status_code == status, resp.content


@pytest.mark.parametrize("setting", ["count", "refuse"])
@pytest.mark.parametrize("changes", [{"content_type": None}, {"subject": "another name"}])
def test_no_content_type_and_another_sub_stay_accepted(monkeypatch, setting, changes):
    client = _client(monkeypatch, setting)
    resp = _post(client, _statement(Ed25519PrivateKey.generate(), "log-k", _GOOD, **changes))
    assert resp.status_code == 200, resp.content
    assert get_service().checkpoint_checks_tally == {}


@pytest.mark.parametrize("setting", ["count", "refuse"])
def test_growth_without_a_proof_stays_registered_under_warn(monkeypatch, setting):
    monkeypatch.setenv("CAPSULE_ANCHOR_REQUIRE_CONSISTENCY_PROOF", "warn")
    client = _client(monkeypatch, setting)
    key = Ed25519PrivateKey.generate()
    assert _post(client, _statement(key, "log-p", _GOOD, subject="log-p")).status_code == 200
    grown = _claims(log_size=3, prev_size=1, prev_commitment=cbor2.dumps([_PEAK], canonical=True))
    resp = _post(client, _statement(key, "log-p", _enc(grown), subject="log-p"))
    assert resp.status_code == 200, resp.content
    assert resp.json()["continuity_grade"] == "registered"
    assert resp.json()["continuity_reason"] == "no consistency_proof"


def test_entries_says_it_asserts_no_continuity(monkeypatch):
    client = _client(monkeypatch, "refuse")
    resp = _post(client, _statement(Ed25519PrivateKey.generate(), "log-s", _GOOD), "/entries")
    assert resp.status_code == 201, resp.content
    assert resp.headers["CLL-Continuity-Reason"] == "this endpoint asserts no continuity"


def test_an_unknown_setting_stops_the_start(monkeypatch):
    with pytest.raises(RuntimeError, match="CAPSULE_ANCHOR_CHECKPOINT_CHECKS"):
        _client(monkeypatch, "warn")


@pytest.mark.parametrize("setting", ["count", "refuse"])
def test_a_restart_without_a_proof_names_the_proof(monkeypatch, setting):
    monkeypatch.setenv("CAPSULE_ANCHOR_REQUIRE_CONSISTENCY_PROOF", "warn")
    client = _client(monkeypatch, setting)
    key = Ed25519PrivateKey.generate()
    assert _post(client, _statement(key, "log-x", _GOOD, subject="log-x")).status_code == 200
    restart = _claims(commitment=cbor2.dumps([b"\x22" * 32], canonical=True))
    ordered = _post(client, _statement(key, "log-x", _enc(restart), subject="log-x"))
    assert ordered.json()["continuity_grade"] == "registered", ordered.content
    assert ordered.json()["continuity_reason"] == "no consistency_proof"
    unordered = _post(client, _statement(key, "log-x", cbor2.dumps(restart), subject="log-x"))
    assert unordered.json()["continuity_reason"] == (
        "claims out of order, or no consistency_proof for a log already held"
    )


def test_key_order_on_a_log_that_did_not_grow(monkeypatch):
    client = _client(monkeypatch, "refuse")
    key = Ed25519PrivateKey.generate()
    assert _post(client, _statement(key, "log-n", _GOOD, subject="log-n")).status_code == 200
    same = _claims(prev_size=1, prev_commitment=cbor2.dumps([_PEAK], canonical=True))
    resp = _post(client, _statement(key, "log-n", cbor2.dumps(same), subject="log-n"))
    assert resp.status_code == 200, resp.content
    assert resp.json()["continuity_reason"] == "claims out of order"
