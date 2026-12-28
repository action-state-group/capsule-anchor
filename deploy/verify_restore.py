#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Integrity check for a restored capsule-anchor Postgres log store.

Connects to a Postgres database (the restore target, not the live service) and
checks the append-only ``log_entries`` table (``PostgresLogStore``): ``log_index``
runs 0, 1, 2, ... with no gap, and each entry's ``prev_log_hash`` is the head hash
of the entry before it. The chain does not cover the newest entry's own row, so
give the root the live witness published: ``--expect-size`` and ``--expect-root``
(``tree_size`` and ``latest_root_hash`` of its ``/health``) check that the first
``tree_size`` entries restored are the ones that root commits to.

It does not import the application or need its signing key, so it shows that the
data survived, not that the app starts.

Usage:
    python3 deploy/verify_restore.py DATABASE_URL [--expect-size N --expect-root HEX]

``PGPASSWORD`` supplies the password when the URL carries none.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys


def entry_head_hash(log_index: int, payload_hash: str, prev_log_hash: str | None) -> str:
    """Mirrors the service's ``tree_head_payload``: SHA-256 of the sorted, compact
    JSON of the three fields."""
    payload = json.dumps(
        {"log_index": log_index, "payload_hash": payload_hash, "prev_log_hash": prev_log_hash},
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    return hashlib.sha256(payload).hexdigest()


def leaf_payload(log_index: int, kind: str, logged_at: str, payload_hash: str, prev_log_hash: str | None) -> bytes:
    """Mirrors the service's ``ct_leaf_payload``: the bytes of an entry's Merkle leaf."""
    if kind == "scitt_statement":
        return bytes.fromhex(payload_hash)
    return json.dumps(
        {"log_index": log_index, "kind": kind, "payload_hash": payload_hash,
         "prev_log_hash": prev_log_hash, "logged_at": logged_at},
        sort_keys=True,
        separators=(",", ":"),
    ).encode()


def merkle_root(rows: list[tuple]) -> str:
    """The RFC 9162 Merkle tree hash over the entries' leaves."""
    # One subtree root per power of two, as they complete.
    stack: list[tuple[int, bytes]] = []
    for row in rows:
        size, node = 1, hashlib.sha256(b"\x00" + leaf_payload(*row)).digest()
        while stack and stack[-1][0] == size:
            node = hashlib.sha256(b"\x01" + stack.pop()[1] + node).digest()
            size *= 2
        stack.append((size, node))
    if not stack:
        return hashlib.sha256(b"").hexdigest()
    root = stack.pop()[1]
    while stack:
        root = hashlib.sha256(b"\x01" + stack.pop()[1] + root).digest()
    return root.hex()


def check(rows: list[tuple[int, str, str, str, str | None]], expect_size: int | None = None,
          expect_root: str | None = None) -> str | None:
    """``rows`` are ``(log_index, kind, logged_at, payload_hash, prev_log_hash)`` in index order,
    ``logged_at`` as the ISO 8601 text of the UTC time.
    The first fault found, or ``None``."""
    if not rows:
        return "log_entries is empty"
    head = None
    for expected, (log_index, _, _, payload_hash, prev_log_hash) in enumerate(rows):
        if log_index != expected:
            return f"log_index {log_index} found where {expected} was expected"
        if prev_log_hash != head:
            return f"hash chain broken at log_index {log_index}"
        head = entry_head_hash(log_index, payload_hash, prev_log_hash)
    if expect_size is not None:
        if len(rows) < expect_size:
            return f"{len(rows)} entries, fewer than the {expect_size} expected"
        if merkle_root(rows[:expect_size]) != expect_root:
            return f"the root over the first {expect_size} entries differs from the expected root"
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("database_url")
    parser.add_argument("--expect-size", type=int)
    parser.add_argument("--expect-root")
    args = parser.parse_args(argv)
    if (args.expect_size is None) != (args.expect_root is None):
        parser.error("--expect-size and --expect-root go together")
    if args.expect_size is not None and args.expect_size < 1:
        parser.error("--expect-size must be at least 1")

    import psycopg

    with psycopg.connect(args.database_url) as conn, conn.cursor() as cur:
        # A leaf holds the time as UTC text.
        cur.execute("SET TIME ZONE 'UTC'")
        cur.execute("SELECT log_index, kind, logged_at, payload_hash, prev_log_hash FROM log_entries ORDER BY log_index")
        rows = [
            (index, kind, logged_at if isinstance(logged_at, str) else logged_at.isoformat(), digest, prev)
            for index, kind, logged_at, digest, prev in cur.fetchall()
        ]

    fault = check(rows, args.expect_size, args.expect_root)
    if fault:
        print(f"FAIL: {fault}.")
        return 1
    print(f"PASS: {len(rows)} entries, contiguous log_index, unbroken hash chain.")
    if args.expect_size is not None:
        print(f"PASS: the root over the first {args.expect_size} entries is the expected one.")
    else:
        print("NOT CHECKED: no --expect-root, so the entries were not compared with a published root.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
