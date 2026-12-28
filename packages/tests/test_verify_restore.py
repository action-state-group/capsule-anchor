"""``deploy/verify_restore.py`` against entries a real service wrote."""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest
from capsule_anchor.anchoring.router import get_service
from capsule_anchor.app import create_app
from fastapi.testclient import TestClient

_SPEC = importlib.util.spec_from_file_location(
    "verify_restore", Path(__file__).resolve().parents[2] / "deploy" / "verify_restore.py"
)
verify_restore = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(verify_restore)


def _rows(count: int) -> tuple[list, str]:
    client = TestClient(create_app())
    for i in range(count):
        resp = client.post("/anchor/anchor", json={"tenant_id": "t", "root_hash": f"{i + 1:064x}", "seq_from": i, "seq_to": i})
        assert resp.status_code == 200, resp.content
    service = get_service()
    entries = service._store.all_entries()
    rows = [(e.log_index, e.kind, e.logged_at.isoformat(), e.payload_hash, e.prev_log_hash) for e in entries]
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
    changed = [rows[0], (*rows[1][:3], "0" * 64, rows[1][4]), *rows[2:]]
    assert "chain broken at log_index 2" in verify_restore.check(changed)
    assert "fewer" in verify_restore.check(rows[:3], 4, root)
    # The chain cannot see a change to the newest row; the published root can.
    last = [*rows[:3], (*rows[3][:3], "0" * 64, rows[3][4])]
    assert verify_restore.check(last) is None
    assert "differs" in verify_restore.check(last, 4, root)


def test_later_entries_than_the_reading_are_allowed():
    rows, _ = _rows(5)
    assert verify_restore.check(rows, 3, verify_restore.merkle_root(rows[:3])) is None


@pytest.mark.parametrize("args", [["--expect-size", "1"], ["--expect-root", "aa"], ["--expect-size", "0", "--expect-root", "aa"]])
def test_the_expected_size_and_root_go_together(args):
    with pytest.raises(SystemExit):
        verify_restore.main(["postgresql://unused", *args])


def test_a_statement_entry_has_the_statement_digest_as_its_leaf():
    row = (0, "scitt_statement", "2026-01-01T00:00:00+00:00", "ab" * 32, None)
    assert verify_restore.leaf_payload(*row) == bytes.fromhex("ab" * 32)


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
    health = client.get("/health").json()
    args = [url, "--expect-size", str(health["tree_size"]), "--expect-root", health["latest_root_hash"]]
    assert verify_restore.main(args) == 0, capsys.readouterr().out
