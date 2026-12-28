"""``deploy/verify_restore.py`` against entries a real service wrote."""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path

import pytest
from capsule_anchor.anchoring import ct
from capsule_anchor.anchoring.router import get_service
from capsule_anchor.anchoring.service import ct_leaf_hash
from capsule_anchor.anchoring.store import _sig_to_json
from capsule_anchor.app import create_app
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi.testclient import TestClient

_SPEC = importlib.util.spec_from_file_location(
    "verify_restore", Path(__file__).resolve().parents[2] / "deploy" / "verify_restore.py"
)
verify_restore = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(verify_restore)


def _with(row: tuple, at: int, value) -> tuple:
    return (*row[:at], value, *row[at + 1:])


def _public_key():
    """Of the service :func:`_rows` just wrote with."""
    hex_key = get_service().authority_pubkey().hex()
    return Ed25519PublicKey.from_public_bytes(bytes.fromhex(hex_key))


def _rows(count: int) -> tuple[list, str]:
    client = TestClient(create_app())
    for i in range(count):
        resp = client.post("/anchor/anchor", json={"tenant_id": "t", "root_hash": f"{i + 1:064x}", "seq_from": i, "seq_to": i})
        assert resp.status_code == 200, resp.content
    service = get_service()
    entries = service._store.all_entries()
    rows = [(e.log_index, e.kind, e.logged_at.isoformat(), e.payload_hash, e.prev_log_hash,
             _sig_to_json(e.log_signature)) for e in entries]
    return rows, service._tree.root(len(rows))


@pytest.mark.parametrize("count", [1, 2, 7])
def test_a_faithful_copy_passes_with_the_services_own_root(count):
    rows, root = _rows(count)
    assert len(rows) == count
    assert verify_restore.check(rows) is None
    assert verify_restore.check(rows, count, root) is None


def test_each_fault_is_named():
    rows, root = _rows(4)
    assert "empty" in verify_restore.check([])
    assert "expected" in verify_restore.check([rows[0], rows[2], rows[3]])
    changed = [rows[0], _with(rows[1], 3, "0" * 64), *rows[2:]]
    assert "chain broken at log_index 2" in verify_restore.check(changed)
    assert "fewer" in verify_restore.check(rows[:3], 4, root)
    # The chain cannot see a change to the newest row; the published root can.
    last = [*rows[:3], _with(rows[3], 3, "0" * 64)]
    assert verify_restore.check(last) is None
    assert "differs" in verify_restore.check(last, 4, root)


def test_digests_and_signatures_are_checked():
    rows, root = _rows(3)
    key = _public_key()
    assert verify_restore.check(rows, 3, root, key) is None
    assert "not a SHA-256" in verify_restore.check([rows[0], _with(rows[1], 3, "bad")], 1, root)
    assert "cannot be read" in verify_restore.check([*rows[:2], _with(rows[2], 5, "{}")])
    sig = json.loads(rows[2][5])
    sig["signature"] = "00" * 64
    forged = [*rows[:2], _with(rows[2], 5, json.dumps(sig))]
    assert verify_restore.check(forged) is None
    assert "does not verify" in verify_restore.check(forged, public_key=key)


@pytest.mark.parametrize(
    ("field", "value", "fault"),
    [
        ("created_at", "2026-01-01X00:00:00Z", "cannot be read"),
        ("alg", "none", "not an Ed25519"),
        ("key_id", "0" * 16, "another key"),
        ("signature", "zz", "64 bytes of hex"),
    ],
)
def test_each_signature_field_is_checked(field, value, fault):
    rows, _ = _rows(2)
    sig = {**json.loads(rows[1][5]), field: value}
    changed = [rows[0], _with(rows[1], 5, json.dumps(sig))]
    assert fault in verify_restore.check(changed, public_key=_public_key())
    # Without a key only the key_id cannot be judged.
    assert (verify_restore.check(changed) is None) == (field == "key_id")


def test_a_given_host_wins_over_hostaddr(monkeypatch):
    psycopg = pytest.importorskip("psycopg")

    seen = {}

    def connect(*args, **params):
        seen.update(params, env=os.environ.get("PGHOSTADDR"))
        raise RuntimeError("stop here")

    # Undone before the database fixture, which connects too, tears down.
    with monkeypatch.context() as patch:
        patch.setattr(psycopg, "connect", connect)
        patch.setenv("PGHOSTADDR", "192.0.2.1")
        with pytest.raises(RuntimeError):
            verify_restore.main(["postgresql://u@db/x?hostaddr=192.0.2.2", "--host", "/tmp/sockets"])
    assert seen["host"] == "/tmp/sockets" and "hostaddr" not in seen and seen["env"] is None


def test_later_entries_than_the_reading_are_allowed():
    rows, _ = _rows(5)
    leaves = [ct_leaf_hash(verify_restore.read_entry(row)) for row in rows[:3]]
    assert verify_restore.check(rows, 3, ct.merkle_tree_hash(leaves)) is None


@pytest.mark.parametrize("args", [["--expect-size", "1"], ["--expect-root", "aa"], ["--expect-size", "0", "--expect-root", "aa"]])
def test_the_expected_size_and_root_go_together(args, monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    with pytest.raises(SystemExit):
        verify_restore.main(["postgresql://unused", *args])


def test_against_a_postgres_log_store(monkeypatch, capsys):
    if not os.environ.get("CAPSULE_ANCHOR_TEST_DATABASE_URL"):
        pytest.skip("CAPSULE_ANCHOR_TEST_DATABASE_URL is not set")
    # conftest.py points the service at a fresh schema of that database.
    url = os.environ["CAPSULE_ANCHOR_DATABASE_URL"]
    monkeypatch.delenv("CAPSULE_ANCHOR_INSECURE_IN_MEMORY", raising=False)
    client = TestClient(create_app())
    for i in range(3):
        body = {"tenant_id": "t", "root_hash": f"{i + 1:064x}", "seq_from": i, "seq_to": i}
        assert client.post("/anchor/anchor", json=body).status_code == 200
    sth = client.get("/anchor/sth").json()
    pubkey = client.get("/anchor/log-pubkey").json()["pubkey_hex"]
    monkeypatch.setenv("DATABASE_URL", url)
    args = ["--public-key", pubkey, "--expect-size", str(sth["tree_size"]), "--expect-root", sth["root_hash"]]
    assert verify_restore.main(args) == 0, capsys.readouterr().out
