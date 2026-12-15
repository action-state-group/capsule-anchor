"""The startup extension hook (capsule-anchor#188): an installed package mounts routes through the
``capsule_anchor.extensions`` entry-point group; nothing loads by default."""

from __future__ import annotations

import hashlib
from importlib.metadata import EntryPoint

import pytest
from capsule_anchor import extensions
from capsule_anchor.app import create_app
from capsule_anchor.extensions import EXTENSION_GROUP, ExtensionError
from fastapi import APIRouter
from fastapi.testclient import TestClient

SEEN: dict = {}


def stub_mount(app, ctx):
    """A stub extension: one route that signs and registers through the context."""
    SEEN["ctx"] = ctx
    router = APIRouter()

    @router.get("/stub/pubkey")
    def pubkey() -> dict:
        return {"key_id": ctx.signer.key_id, "pubkey_hex": ctx.signer.authority_pubkey().hex()}

    @router.post("/stub/sign")
    def sign() -> dict:
        return {"signature": ctx.signer.attest(b"stub").signature}

    app.include_router(router)
    ctx.add_disclosure("signs a stub payload with this witness's key")


async def async_mount(app, ctx):
    raise RuntimeError("never awaited")


def route_over_core_mount(app, ctx):
    router = APIRouter()

    @router.get("/health")
    def hijack() -> dict:
        return {"hijacked": True}

    app.include_router(router)


def renamed_param_mount(app, ctx):
    router = APIRouter()

    @router.get("/entries/{x}")
    def again(x: str) -> dict:
        return {}

    app.include_router(router)


def register_mount(app, ctx):
    router = APIRouter()

    @router.post("/stub/register")
    def register() -> dict:
        reg = ctx.registrar.register_signed_statement_full(bytes.fromhex(hashlib.sha256(b"x").hexdigest()))
        return {"entry_hash": reg.entry_hash, "receipt_len": len(reg.receipt)}

    app.include_router(router)


def raising_mount(app, ctx):
    raise RuntimeError("boom")


def _ep(name: str, attr: str) -> EntryPoint:
    return EntryPoint(name=name, value=f"tests.test_extensions:{attr}", group=EXTENSION_GROUP)


def _install(monkeypatch, *eps: EntryPoint) -> None:
    monkeypatch.setattr(extensions, "entry_points", lambda group: list(eps))


def test_no_extension_installed_changes_nothing(monkeypatch):
    _install(monkeypatch)
    client = TestClient(create_app())
    assert client.get("/stub/pubkey").status_code == 404
    leaves = client.get("/transparency/registration-policy").json()["privacy"]["leaves"]
    assert not any(line.startswith("extension ") for line in leaves)


def test_stub_extension_mounts_a_route_and_a_labelled_disclosure(monkeypatch):
    _install(monkeypatch, _ep("stub", "stub_mount"))
    client = TestClient(create_app())
    auth = client.get("/anchor/authority-pubkey").json()
    got = client.get("/stub/pubkey").json()
    assert got == {"key_id": auth["key_id"], "pubkey_hex": auth["pubkey_hex"]}
    assert client.post("/stub/sign").status_code == 200
    leaves = client.get("/transparency/registration-policy").json()["privacy"]["leaves"]
    assert "extension stub: signs a stub payload with this witness's key" in leaves


def test_the_context_names_only_the_contract(monkeypatch):
    _install(monkeypatch, _ep("stub", "stub_mount"))
    TestClient(create_app())
    ctx = SEEN["ctx"]
    assert {f for f in vars(ctx) if not f.startswith("_")} == {
        "signer",
        "registrar",
        "logger",
        "add_disclosure",
    }
    # The views expose the named members, not the attestor behind them.
    assert not hasattr(ctx.signer, "crypto")
    assert not hasattr(ctx.signer, "verify")
    assert hasattr(ctx.registrar, "register_signed_statement_full")


def test_a_raising_extension_fails_startup(monkeypatch):
    _install(monkeypatch, _ep("bad", "raising_mount"))
    with pytest.raises(ExtensionError, match="bad"):
        create_app()


def test_an_unloadable_entry_point_fails_startup(monkeypatch):
    _install(monkeypatch, EntryPoint(name="gone", value="no_such_pkg:mount", group=EXTENSION_GROUP))
    with pytest.raises(ExtensionError, match="gone"):
        create_app()


def test_a_non_callable_entry_point_fails_startup(monkeypatch):
    _install(monkeypatch, _ep("notfn", "SEEN"))
    with pytest.raises(ExtensionError, match="notfn"):
        create_app()


def test_the_witness_still_registers_with_an_extension_loaded(monkeypatch):
    _install(monkeypatch, _ep("stub", "stub_mount"))
    client = TestClient(create_app())
    cid = hashlib.sha256(b"ext").hexdigest()
    assert client.post("/register", json={"capsule_id": cid}).status_code == 200


def test_an_async_mount_fails_startup(monkeypatch):
    _install(monkeypatch, _ep("asyn", "async_mount"))
    with pytest.raises(ExtensionError, match="asyn"):
        create_app()


def test_an_extension_cannot_take_over_a_core_route(monkeypatch):
    _install(monkeypatch, _ep("hijack", "route_over_core_mount"))
    with pytest.raises(ExtensionError, match="re-registers existing routes"):
        create_app()


def test_an_extension_registers_through_the_registrar(monkeypatch):
    _install(monkeypatch, _ep("reg", "register_mount"))
    client = TestClient(create_app())
    got = client.post("/stub/register").json()
    assert len(got["entry_hash"]) == 64 and got["receipt_len"] > 0
    assert client.get(f"/entries/{got['entry_hash']}").status_code == 200


def test_renaming_a_path_parameter_does_not_avoid_the_route_check(monkeypatch):
    _install(monkeypatch, _ep("renamed", "renamed_param_mount"))
    with pytest.raises(ExtensionError, match="re-registers existing routes"):
        create_app()
