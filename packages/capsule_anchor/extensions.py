"""Startup extension hook (provisional, v0: the contract may change before a release).

An extension is a separately installed package that adds routes or policy to this
witness. It registers a callable under the entry-point group ``capsule_anchor.extensions``::

    [project.entry-points."capsule_anchor.extensions"]
    my_extension = "my_package:mount"

``mount(app, ctx)`` runs once at startup, after the core routes are mounted, and may
call ``app.include_router``. No extension is bundled; every installed package that registers the
entry point is loaded at startup. With none installed the service is the witness plus SCRAPI. A callable (a plain function, never `async`) that raises, or an entry point that
cannot be loaded, fails startup (an operator never runs a half-mounted extension
unknowingly). An extension decides for itself when it is active, for example from its own
environment variables, and mounts nothing when it is not.

``ctx`` (``ExtensionContext``) carries only:

- ``signer``: ``attest(payload)``, ``key_id`` and ``authority_pubkey()`` of the witness's
  authority key. Anything an extension signs through it is signed with the witness's key,
  so an operator installs an extension knowingly.
- ``registrar``: ``register_signed_statement_full(statement_bytes)``, which appends to the
  witness's log.
- ``logger``: a logger named for the extension.
- ``add_disclosure(text)``: adds a line to the ``privacy.leaves`` list of
  ``GET /transparency/registration-policy``, shown as the extension's own
  (``extension <name>: <text>``), never as a statement of the witness.

An extension owns its own request-size caps and rate limits.
"""

from __future__ import annotations

import inspect
import re
import logging
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from importlib.metadata import EntryPoint, entry_points
from typing import Any, Protocol

EXTENSION_GROUP = "capsule_anchor.extensions"


class ExtensionError(RuntimeError):
    """An extension could not be loaded or mounted; startup stops."""


class Signer(Protocol):
    def attest(self, payload: bytes): ...

    @property
    def key_id(self) -> str: ...

    def authority_pubkey(self) -> bytes: ...


class Registrar(Protocol):
    def register_signed_statement_full(self, statement_bytes: bytes): ...


@dataclass(frozen=True)
class ExtensionContext:
    signer: Signer
    registrar: Registrar
    logger: logging.Logger
    add_disclosure: Callable[[str], None]


class _SignerView:
    """Only what ``Signer`` names of the attestor, so the rest of it is not contract."""

    def __init__(self, attestor: Any) -> None:
        self._attestor = attestor

    def attest(self, payload: bytes):
        return self._attestor.attest(payload)

    @property
    def key_id(self) -> str:
        return self._attestor.key_id

    def authority_pubkey(self) -> bytes:
        return self._attestor.authority_pubkey()


class _RegistrarView:
    def __init__(self, service: Any) -> None:
        self._service = service

    def register_signed_statement_full(self, statement_bytes: bytes):
        return self._service.register_signed_statement_full(statement_bytes)


def _route_keys_of(routes: Iterable[Any], prefix: str = "") -> set[tuple[str, str]]:
    """(method, path) of every route, looking inside routers included with include_router
    (FastAPI keeps those as one wrapper holding the original router and its prefix)."""
    keys: set[tuple[str, str]] = set()
    for route in routes:
        inner = getattr(route, "original_router", None)
        if inner is not None:
            nested = prefix + (route.include_context.prefix or "")
            keys |= _route_keys_of(inner.routes, nested)
            continue
        path = getattr(route, "path", None)
        for method in getattr(route, "methods", None) or ():
            keys.add((method, re.sub(r"\{[^}]*\}", "{}", prefix + path)))
    return keys


def load_extensions(
    app: Any,
    attestor: Any,
    service: Any,
    disclosures: list[str],
    entry_point_list: Iterable[EntryPoint] | None = None,
) -> list[str]:
    """Mount every installed extension; return their names. Raises ``ExtensionError``."""
    eps = list(entry_points(group=EXTENSION_GROUP) if entry_point_list is None else entry_point_list)
    names: list[str] = []
    for ep in sorted(eps, key=lambda e: e.name):
        try:
            mount = ep.load()
            if not callable(mount):
                raise TypeError("the entry point is not callable")
            ctx = ExtensionContext(
                signer=_SignerView(attestor),
                registrar=_RegistrarView(service),
                logger=logging.getLogger(f"capsule_anchor.extension.{ep.name}"),
                add_disclosure=lambda text, _n=ep.name: disclosures.append(f"extension {_n}: {text}"),
            )
            before = _route_keys_of(app.routes)
            n_before = len(app.routes)
            result = mount(app, ctx)
            if inspect.isawaitable(result):
                if inspect.iscoroutine(result):
                    result.close()
                raise TypeError("mount must be a plain function, not async")
            clash = before & _route_keys_of(app.routes[n_before:])
            if clash:
                raise ValueError(f"it re-registers existing routes: {sorted(clash)}")
        except Exception as exc:  # noqa: BLE001 - any failure of an extension stops startup
            raise ExtensionError(f"extension {ep.name!r} failed to mount: {exc}") from exc
        names.append(ep.name)
    return names
