#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Integrity check for a restored capsule-anchor Postgres log store.

Connects to the restored database (not the live service) and checks the
append-only ``log_entries`` table (``PostgresLogStore``): ``log_index`` runs
0, 1, 2, ... with no gap, every ``payload_hash`` is a SHA-256 digest, each
entry's ``prev_log_hash`` is the head hash of the entry before it, and every
``log_signature`` is well formed. With ``--public-key`` (``pubkey_hex`` of the
live ``/anchor/log-pubkey``) every signature is verified too. With
``--expect-size`` and ``--expect-root`` (``tree_size`` and ``root_hash`` of one
answer of the live ``/anchor/sth``) the first ``tree_size`` entries restored
must be the ones that root commits to; the chain alone does not cover the newest
entry.

Rows are read, chained and hashed with the service's own code, so it needs this
package installed (``pip install ".[postgres]"``). It needs no signing key and does
not start the service.

Usage:
    python3 deploy/verify_restore.py [DATABASE_URL] [--host H] [--port P]
        [--public-key HEX] [--expect-size N --expect-root HEX]

Without DATABASE_URL the URL is read from the environment variable of that name,
which keeps its password off the command line. ``--host`` and ``--port`` replace
where the URL points (a local Cloud SQL Auth Proxy).
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys

from capsule_anchor.anchoring import ct
from capsule_anchor.anchoring.service import ct_leaf_hash, tree_head_payload
from capsule_anchor.contracts.types import Signature, TransparencyLogEntry


def read_entry(row: tuple) -> TransparencyLogEntry:
    """A row as the service reads it; ``ValueError`` when it could not."""
    log_index, kind, logged_at, payload_hash, prev_log_hash, log_signature = row
    if not isinstance(payload_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", payload_hash):
        raise ValueError("payload_hash is not a SHA-256 digest")
    return TransparencyLogEntry(
        log_index=log_index,
        kind=kind,
        logged_at=logged_at,
        payload_hash=payload_hash,
        prev_log_hash=prev_log_hash,
        log_signature=Signature.model_validate_json(log_signature),
    )


def signature_fault(sig: Signature, payload: bytes, public_key=None) -> str | None:
    """Why ``sig`` is not an Ed25519 signature, or with ``public_key`` not that key's
    signature of ``payload``; ``None`` otherwise."""
    if sig.alg != "ed25519":
        return "is not an Ed25519 signature"
    if not re.fullmatch(r"[0-9a-f]{128}", sig.signature):
        return "is not 64 bytes of hex"
    if public_key is None:
        return None
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    raw_key = public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
    if sig.key_id != hashlib.sha256(raw_key).hexdigest()[:16]:
        return "names another key"
    try:
        public_key.verify(bytes.fromhex(sig.signature), payload)
    except InvalidSignature:
        return "does not verify"
    return None


def check(rows: list[tuple], expect_size: int | None = None, expect_root: str | None = None,
          public_key=None) -> str | None:
    """``rows`` are ``(log_index, kind, logged_at, payload_hash, prev_log_hash,
    log_signature)`` in index order. The first fault found, or ``None``."""
    if not rows:
        return "log_entries is empty"
    head, leaves = None, []
    for expected, row in enumerate(rows):
        if row[0] != expected:
            return f"log_index {row[0]} found where {expected} was expected"
        try:
            entry = read_entry(row)
        except ValueError as exc:
            return f"the entry at log_index {expected} cannot be read: {str(exc).splitlines()[0]}"
        if entry.prev_log_hash != head:
            return f"hash chain broken at log_index {expected}"
        payload = tree_head_payload(entry.log_index, entry.payload_hash, entry.prev_log_hash)
        fault = signature_fault(entry.log_signature, payload, public_key)
        if fault:
            return f"log_signature at log_index {expected} {fault}"
        head = hashlib.sha256(payload).hexdigest()
        leaves.append(ct_leaf_hash(entry))
    if expect_size is not None:
        if len(rows) < expect_size:
            return f"{len(rows)} entries, fewer than the {expect_size} expected"
        if ct.merkle_tree_hash(leaves[:expect_size]) != expect_root:
            return f"the root over the first {expect_size} entries differs from the expected root"
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("database_url", nargs="?", default=os.environ.get("DATABASE_URL"))
    parser.add_argument("--host")
    parser.add_argument("--port", type=int)
    parser.add_argument("--public-key")
    parser.add_argument("--expect-size", type=int)
    parser.add_argument("--expect-root")
    args = parser.parse_args(argv)
    if not args.database_url:
        parser.error("no DATABASE_URL")
    if (args.expect_size is None) != (args.expect_root is None):
        parser.error("--expect-size and --expect-root go together")
    if args.expect_size is not None and args.expect_size < 1:
        parser.error("--expect-size must be at least 1")

    public_key = None
    if args.public_key:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        public_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(args.public_key))

    import psycopg
    from psycopg.conninfo import conninfo_to_dict

    params = conninfo_to_dict(args.database_url)
    params.update({k: v for k, v in (("host", args.host), ("port", args.port)) if v is not None})
    if args.host is not None:
        # hostaddr, in the URL or in PGHOSTADDR, would win over host.
        params.pop("hostaddr", None)
        os.environ.pop("PGHOSTADDR", None)

    with psycopg.connect(**params) as conn, conn.cursor() as cur:
        # A leaf is hashed from the UTC time the service appended.
        cur.execute("SET TIME ZONE 'UTC'")
        cur.execute(
            "SELECT log_index, kind, logged_at, payload_hash, prev_log_hash, log_signature "
            "FROM log_entries ORDER BY log_index"
        )
        rows = cur.fetchall()

    fault = check(rows, args.expect_size, args.expect_root, public_key)
    if fault:
        print(f"FAIL: {fault}.")
        return 1
    print(f"PASS: {len(rows)} entries, contiguous log_index, unbroken hash chain.")
    if public_key is None:
        print("NOT CHECKED: no --public-key, so no signature was verified.")
    else:
        print("PASS: every log_signature verifies.")
    if args.expect_size is None:
        print("NOT CHECKED: no --expect-root, so the entries were not compared with a published root.")
    else:
        print(f"PASS: the root over the first {args.expect_size} entries is the expected one.")
        if len(rows) > args.expect_size:
            print(f"NOTE: {len(rows) - args.expect_size} later entries are not covered by that root.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
