#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Burst test for a witness: concurrent POST /checkpoints and reads.

Several logs submit at once: one log whose success rate is reported on its own,
and others as background load. Each submits its first checkpoint and then
heartbeats of the same one-leaf log, so every submission is one a witness
accepts, and each one it accepts is a permanent entry in its log. The answer is
per log and per read route, the status codes, the rate achieved, and the
latencies of accepted and of refused or failed requests apart: does the rate
limit protect the service without starving one log?

``--key-hex`` with ``--log-id`` names a log that may be run again: its one leaf
comes from the key, so the next run carries on from the witness's state: its
first submission is then answered 409, and counted like any other.

A host that is not this machine or a private address is refused unless
``--allow-public-host`` is given.

Usage:
    python3 deploy/burst_test.py --host http://127.0.0.1:8000 \\
        --other-logs 5 --rate 20 --duration 30
"""
from __future__ import annotations

import argparse
import asyncio
import collections
import contextlib
import hashlib
import ipaddress
import math
import os
import statistics
import time
from datetime import UTC, datetime
from urllib.parse import urlsplit

import cbor2
import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from scitt_cose.statement import build_signed_statement

_CONTENT_TYPE = "application/cll-checkpoint+cbor"


class Log:
    """One log: a one-leaf tree, checkpointed again and again."""

    def __init__(self, log_id: str, key_hex: str | None = None):
        self.log_id = log_id
        self.key = (
            Ed25519PrivateKey.from_private_bytes(bytes.fromhex(key_hex))
            if key_hex
            else Ed25519PrivateKey.generate()
        )
        # From the key, so that a later run of the same log states the same leaf.
        self._peak = hashlib.sha256(b"burst-test" + self.key.private_bytes_raw()).digest()
        self.started = False

    def checkpoint(self) -> bytes:
        claims = {
            "kind": "cll-checkpoint",
            "log_size": 1,
            "commitment": self._peak,
            "prev_size": 1 if self.started else 0,
            "prev_commitment": self._peak if self.started else b"",
            # To the microsecond, so that no two heartbeats are the same statement.
            "issued_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        }
        pem = self.key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
        return build_signed_statement(
            cbor2.dumps(claims, canonical=True),
            alg="EdDSA",
            private_key_pem=pem,
            issuer=self.log_id,
            subject=self.log_id,
            content_type=_CONTENT_TYPE,
            kid=self.key.public_key().public_bytes_raw(),
        )

    def held_already(self, resp: httpx.Response) -> bool:
        """Whether ``resp`` refuses a first checkpoint because the witness holds this log."""
        if self.started or resp.status_code != 409:
            return False
        try:
            detail = resp.json().get("detail")
        except (ValueError, AttributeError):
            return False
        return isinstance(detail, dict) and detail.get("last_accepted_mmr_size") == 1


def is_local(url: str) -> bool:
    """Whether ``url`` names this machine or a private address. A host name other
    than ``localhost`` counts as public, whatever it resolves to."""
    host = urlsplit(url).hostname or ""
    if host == "localhost":
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_loopback or address.is_private


async def _fire(client: httpx.AsyncClient, method: str, url: str, **kwargs):
    """``(response or None, status code or -1, seconds)``."""
    start = time.monotonic()
    try:
        resp = await client.request(method, url, **kwargs)
        return resp, resp.status_code, time.monotonic() - start
    except httpx.HTTPError as exc:
        print(f"  request error: {exc}")
        return None, -1, time.monotonic() - start


def client_for(transport: httpx.AsyncBaseTransport | None = None) -> httpx.AsyncClient:
    """A client that goes to the host it is given and nowhere else: no proxy from
    the environment, no redirect."""
    return httpx.AsyncClient(timeout=10.0, transport=transport, trust_env=False, follow_redirects=False)


async def run(args: argparse.Namespace, transport: httpx.AsyncBaseTransport | None = None) -> tuple[dict, float]:
    """The samples ``{label: [(status code, seconds)]}`` and how long the run took."""
    logs = {"measured log": Log(args.log_id, args.key_hex)}
    for i in range(args.other_logs):
        logs[f"other log {i}"] = Log(f"burst-test-{os.urandom(4).hex()}")
    results: dict[str, list[tuple[int, float]]] = collections.defaultdict(list)
    start = time.monotonic()
    end_at = start + args.duration
    interval = 1.0 / args.rate
    host = args.host.rstrip("/")
    accepted = asyncio.Event()
    finished = asyncio.Event()

    async def pace(due: float) -> float:
        """Sleep to the next slot, or to the end of the run; a slow answer does
        not push later slots back."""
        due = max(due + interval, time.monotonic())
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(finished.wait(), max(min(due, end_at) - time.monotonic(), 0))
        return due

    async with client_for(transport) as client:

        async def submit(label: str, log: Log) -> None:
            due, sent = time.monotonic(), 0
            while time.monotonic() < end_at and (args.max_per_log is None or sent < args.max_per_log):
                resp, code, latency = await _fire(
                    client, "POST", f"{host}/checkpoints", content=log.checkpoint(),
                    headers={"content-type": _CONTENT_TYPE},
                )
                resumed = resp is not None and log.held_already(resp)
                if resumed or code == 200:
                    log.started = True
                if code == 200:
                    accepted.set()
                results[label].append((code, latency))
                sent += 1
                if args.max_per_log is None or sent < args.max_per_log:
                    due = await pace(due)

        async def read() -> None:
            # An empty log has no tree head, so the reads start at the first entry.
            await accepted.wait()
            due = time.monotonic()
            while not finished.is_set() and time.monotonic() < end_at:
                for path in ("/health", "/anchor/sth"):
                    results[f"read {path}"].append((await _fire(client, "GET", f"{host}{path}"))[1:])
                due = await pace(due)

        reader = asyncio.create_task(read())
        await asyncio.gather(*(submit(label, log) for label, log in logs.items()))
        finished.set()
        if not accepted.is_set():
            reader.cancel()
        await asyncio.gather(reader, return_exceptions=True)
    return results, time.monotonic() - start


def _latencies(samples: list[float]) -> str:
    if not samples:
        return "none"
    p99 = statistics.quantiles(samples, n=100)[98] if len(samples) >= 100 else max(samples)
    return f"{len(samples)} at p50={statistics.median(samples) * 1000:.0f}ms p99={p99 * 1000:.0f}ms"


def report(results: dict, elapsed: float) -> None:
    for label, samples in results.items():
        codes = collections.Counter(code for code, _ in samples)
        good = [latency for code, latency in samples if 200 <= code < 300]
        bad = [latency for code, latency in samples if not 200 <= code < 300]
        print(f"{label}: {len(samples)} requests in {elapsed:.1f}s ({len(samples) / elapsed:.1f}/s), "
              f"status codes {dict(codes)}\n  accepted: {_latencies(good)}\n  refused or failed: {_latencies(bad)}")
    mine = [code for code, _ in results.get("measured log", [])]
    if mine:
        print(f"\nmeasured log accepted: {mine.count(200)}/{len(mine)}")


def parse(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--host", required=True, help="e.g. http://127.0.0.1:8000")
    parser.add_argument("--allow-public-host", action="store_true",
                        help="submit to a host that is not local; the entries stay in its log")
    parser.add_argument("--log-id", default=f"burst-test-{os.urandom(4).hex()}", help="log_id of the measured log")
    parser.add_argument("--key-hex", help="hex Ed25519 seed of the measured log, when the witness pins one")
    parser.add_argument("--other-logs", type=int, default=5, help="logs that add background load")
    parser.add_argument("--rate", type=float, default=10.0, help="requests per second, per log")
    parser.add_argument("--duration", type=float, default=30.0, help="seconds")
    parser.add_argument("--max-per-log", type=int, help="stop each log after this many submissions")
    args = parser.parse_args(argv)
    if urlsplit(args.host).scheme not in ("http", "https"):
        parser.error("--host is an http or https URL")
    finite = math.isfinite(args.rate) and math.isfinite(args.duration)
    if not finite or args.rate <= 0 or args.duration <= 0 or args.other_logs < 0:
        parser.error("--rate and --duration are positive numbers, --other-logs is not negative")
    if args.max_per_log is not None and args.max_per_log < 1:
        parser.error("--max-per-log is at least 1")
    if not args.allow_public_host and not is_local(args.host):
        parser.error("the host is not local; pass --allow-public-host to write permanent entries to it")
    return args


def main(argv: list[str] | None = None) -> None:
    report(*asyncio.run(run(parse(argv))))


if __name__ == "__main__":
    main()
