"""capsule-anchor#201: a prune on one instance never leaves an alternative Receipt behind
that another instance was inserting (Postgres only; needs ``CAPSULE_ANCHOR_TEST_DATABASE_URL``)."""

from __future__ import annotations

import threading
from datetime import UTC, datetime, timedelta

import pytest
from capsule_anchor.anchoring.service import AnchorerService
from capsule_anchor.anchoring.store import PostgresLogStore
from capsule_anchor.signing_key import load_mldsa_receipt_keys

from .pg_isolation import TEST_DATABASE_URL, close_for_good, create_test_schema, drop_test_schema

pytestmark = pytest.mark.skipif(TEST_DATABASE_URL is None, reason="needs a test database")


def test_a_prune_waits_for_an_uncommitted_alternative_and_then_removes_it():
    schema, url = create_test_schema(TEST_DATABASE_URL)
    a = b = None
    try:
        a, b = PostgresLogStore(url), PostgresLogStore(url)
        keys = load_mldsa_receipt_keys({"CAPSULE_ANCHOR_RECEIPT_MLDSA65_KEY": "07" * 32})
        svc = AnchorerService(store=a, mldsa_receipt_keys=keys)
        reg = svc.register_signed_statement_full(bytes.fromhex("21" * 32))
        entry = reg.entry_hash

        # Instance A is inside its transaction: the alternative is inserted, not yet committed.
        a._conn.execute("BEGIN")  # noqa: SLF001
        a._conn.execute(a._PUT_ALT_RECEIPT_SQL, (entry, -49, b"alt", entry))  # noqa: SLF001
        done = threading.Event()

        def prune():
            b.prune_statements_older_than(datetime.now(UTC) + timedelta(days=1))
            done.set()

        t = threading.Thread(target=prune, daemon=True)
        t.start()
        assert not done.wait(1.0), "the prune must wait for the row lock the insert holds"
        a._conn.execute("COMMIT")  # noqa: SLF001
        assert done.wait(10.0)
        t.join()
        assert b.get_statement(entry) is None
        assert b.get_alt_receipt(entry, -49) is None
    finally:
        for store in (a, b):
            if store is not None:
                close_for_good(store)
        drop_test_schema(TEST_DATABASE_URL, schema)
