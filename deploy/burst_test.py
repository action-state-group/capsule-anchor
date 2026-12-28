#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Burst test for a witness: concurrent POST /checkpoints and reads.

Several logs submit at once: one log whose success rate is reported on its own,
and others as background load. Each submits its first checkpoint and then
heartbeats of the same one-leaf log, so every submission is one a witness
accepts, and each one it accepts is a permanent entry in its log. The answer is
a count of status codes and the latencies, per log and per read route: does the
rate limit protect the service without starving one log?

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
import ipaddress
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
        self._peak = os.urandom(32)
        self._accepted = False

    def checkpoint(self) -> bytes:
        claims = {
            "kind": "cll-checkpoint",
            "log_size": 1,
            "commitment": self._peak,
            "prev_size": 1 if self._accepted else 0,
            "prev_commitment": self._peak if self._accepted else b"",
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

    def accepted(self) -> None:
        self._accepted = True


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


async def _fire(client: httpx.AsyncClient, method: str, url: str, **kwargs) -> tuple[int, float]:
    start = time.monotonic()
    try:
        resp = await client.request(method, url, **kwargs)
        return resp.status_code, time.monotonic() - start
    except httpx.HTTPError as exc:
        print(f"  request error: {exc}")
        return -1, time.monotonic() - start


async def run(args: argparse.Namespace, transport: httpx.AsyncBaseTransport | None = None) -> dict:
    measured = Log(args.log_id, args.key_hex)
    logs = {"measured log": measured}
    for i in range(args.other_logs):
        logs[f"other log {i}"] = Log(f"{args.log_id}-other-{i}")
    results: dict[str, list[tuple[int, float]]] = collections.defaultdict(list)
    end_at = time.monotonic() + args.duration
    interval = 1.0 / args.rate
    host = args.host.rstrip("/")

    async with httpx.AsyncClient(timeout=10.0, transport=transport) as client:

        async def submit(label: str, log: Log) -> None:
            while time.monotonic() < end_at:
                code, latency = await _fire(
                    client, "POST", f"{host}/checkpoints", content=log.checkpoint(),
                    headers={"content-type": _CONTENT_TYPE},
                )
                if code == 200:
                    log.accepted()
                results[label].append((code, latency))
                await asyncio.sleep(interval)

        async def read() -> None:
            while time.monotonic() < end_at:
                for path in ("/health", "/anchor/sth"):
                    results[f"read {path}"].append(await _fire(client, "GET", f"{host}{path}"))
                await asyncio.sleep(interval)

        await asyncio.gather(read(), *(submit(label, log) for label, log in logs.items()))
    return results


def report(results: dict) -> None:
    for label, samples in results.items():
        codes = collections.Counter(code for code, _ in samples)
        latencies = [latency for _, latency in samples]
        p50 = statistics.median(latencies)
        p99 = statistics.quantiles(latencies, n=100)[98] if len(latencies) >= 100 else max(latencies)
        print(f"{label}: {len(samples)} requests, status codes {dict(codes)}, "
              f"p50={p50 * 1000:.0f}ms p99={p99 * 1000:.0f}ms")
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
    args = parser.parse_args(argv)
    if urlsplit(args.host).scheme not in ("http", "https"):
        parser.error("--host is an http or https URL")
    if args.rate <= 0 or args.duration <= 0 or args.other_logs < 0:
        parser.error("--rate and --duration are positive, --other-logs is not negative")
    if not args.allow_public_host and not is_local(args.host):
        parser.error("the host is not local; pass --allow-public-host to write permanent entries to it")
    return args


def main(argv: list[str] | None = None) -> None:
    report(asyncio.run(run(parse(argv))))


if __name__ == "__main__":
    main()
