"""SCRAPI resources (draft-ietf-scitt-scrapi-11, the mandatory-to-implement set,
section 1.1): receipt resolution and key discovery.

  GET /entries/{id}                  section 2.4  the Receipt for an EntryID
  GET /.well-known/scitt-keys        section 2.1  COSE Key Set (CBOR array)
  GET /.well-known/scitt-keys/{kid}  section 2.2  one COSE Key

An EntryID is the ``entry_hash`` (64 lowercase hex) a registration route returns.
``/entries/{id}`` resolves only a Receipt first written by a plain registration
(``/register``, ``/v1/digest``, ``/transparency/register-statement``). A checkpoint
receipt carries a grade and a continuity assertion that ``GET /checkpoints/{log_id}``
shows only to a read signed with the log's own key (capsule-anchor#110), so it is never
resolved here; neither is a row stored before the origin was recorded. The response
carries the Receipt and never the Signed Statement.

Registration here is synchronous, so a resource is either present (200) or not (404);
the 204 "still in progress" answer never occurs.

Errors on these routes are RFC 9290 Concise Problem Details
(``application/concise-problem-details+cbor``, title -1, detail -2); the rest of the API
keeps its JSON errors.

Keys: the current authority key plus any retired key listed in the JSON file named by
``CAPSULE_ANCHOR_RETIRED_KEYS_FILE`` (a list of ``{"kid": <text>, "public_key_hex": <64
hex>}``), so a Receipt issued before a rotation still resolves its key. Both key
resources read the same table. A malformed file fails startup.

An entry may add ``"withdrawn": true`` (an optional boolean, ``false`` when absent). The key
stays in both key resources so Receipts it signed still verify, and ``GET /entries/{id}``
answers a plain registration whose Receipt that key signed with the same Receipt re-signed by
the current key at the same leaf (section 2.1; capsule-anchor#191). The re-signed Receipt keeps
the original ``iat`` (the registration time; section 2.1 does not say) and carries the current
``kid`` and ``iss``.
"""

from __future__ import annotations

import base64
import json
import logging
import os
from dataclasses import dataclass

import cbor2
from fastapi import APIRouter, Request, Response

from .router import get_service
from .service import ReceiptReissueError, _decode_cose_sign1
from .store import StoreUnavailable, WriterBusy

COSE_CONTENT_TYPE = "application/cose"
CBOR_CONTENT_TYPE = "application/cbor"
PROBLEM_CONTENT_TYPE = "application/concise-problem-details+cbor"
RETIRED_KEYS_ENV = "CAPSULE_ANCHOR_RETIRED_KEYS_FILE"
KEY_CACHE_CONTROL = "max-age=300"
_RETRY_AFTER_S = 5
logger = logging.getLogger("capsule_anchor")
_PROBLEMS = {
    code: {"content": {PROBLEM_CONTENT_TYPE: {}}, "description": "RFC 9290 concise problem details"}
    for code in (400, 404, 429, 503)
}

# COSE Key common parameters and the OKP / Ed25519 values (RFC 9052 s7, RFC 9053 s7).
_KTY, _KID = 1, 2
_OKP = 1
_CRV, _X = -1, -2
_ED25519 = 6
_NO_KID = object()  # a protected header without the kid label
_COSE_KID_LABEL = 4  # protected header label for a Receipt's kid (RFC 9052 s3.1)


@dataclass(frozen=True)
class _Key:
    kid: str
    public_key: bytes
    withdrawn: bool = False


def load_retired_keys(path: str | None = None) -> list[_Key]:
    """Retired public keys from the file named by ``CAPSULE_ANCHOR_RETIRED_KEYS_FILE``;
    none when it is unset. Raises ``ValueError`` on a malformed file so startup fails."""
    path = path if path is not None else os.environ.get(RETIRED_KEYS_ENV, "")
    if not path:
        return []
    try:
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"{RETIRED_KEYS_ENV}: cannot read {path}: {exc}") from exc
    if not isinstance(raw, list):
        raise ValueError(f"{RETIRED_KEYS_ENV}: {path} must hold a JSON list")
    keys: list[_Key] = []
    for item in raw:
        try:
            kid, pub = item["kid"], bytes.fromhex(item["public_key_hex"])
            withdrawn = item.get("withdrawn", False)
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise ValueError(f"{RETIRED_KEYS_ENV}: bad entry {item!r}") from exc
        if not isinstance(kid, str) or not kid or len(pub) != 32 or not isinstance(withdrawn, bool):
            raise ValueError(f"{RETIRED_KEYS_ENV}: bad entry {item!r}")
        if any(k.kid == kid for k in keys):
            raise ValueError(f"{RETIRED_KEYS_ENV}: kid {kid!r} listed twice")
        keys.append(_Key(kid, pub, withdrawn))
    return keys


def _cose_key(key: _Key) -> dict:
    # No alg (3): the label is optional, and a COSE_Key that names one verifies only that
    # algorithm (RFC 9052 s7.1), so naming either -8 or -19 would stop it verifying the other
    # generation of Receipts this witness has issued.
    return {
        _KTY: _OKP,
        _KID: key.kid.encode("utf-8"),
        _CRV: _ED25519,
        _X: key.public_key,
    }


def _problem(status: int, title: str, detail: str, retry: bool = False) -> Response:
    headers = {"Retry-After": str(_RETRY_AFTER_S)} if retry else {}
    return Response(
        content=cbor2.dumps({-1: title, -2: detail}),
        status_code=status,
        media_type=PROBLEM_CONTENT_TYPE,
        headers=headers,
    )


def _store_problem(exc: Exception) -> Response:
    if isinstance(exc, WriterBusy):
        return _problem(429, "Too Many Requests", "the log is busy; retry", retry=True)
    return _problem(503, "Service Unavailable", "the log database is unavailable; retry", retry=True)


def _b64url(kid: str) -> str:
    return base64.urlsafe_b64encode(kid.encode("utf-8")).rstrip(b"=").decode("ascii")


def _find_key(all_keys: list[_Key], requested: str) -> _Key | None:
    """The key whose ``kid`` text is ``requested``; only when none is, the key whose
    unpadded base64url form is. The text match comes first over every key, so a kid that
    happens to equal another kid's base64url form is never shadowed by it."""
    for key in all_keys:
        if key.kid == requested:
            return key
    for key in all_keys:
        if _b64url(key.kid) == requested:
            return key
    return None


def check_aliases(all_keys: list[_Key]) -> None:
    """Refuse a key set in which one URL names two keys: a kid listed twice with different
    keys, or one key's kid equal to another's base64url form (draft-ietf-scitt-scrapi-11
    section 2.2 forbids such a pair)."""
    owner: dict[str, _Key] = {}
    for key in all_keys:
        for alias in (key.kid, _b64url(key.kid)):
            seen = owner.setdefault(alias, key)
            if seen.kid != key.kid or seen.public_key != key.public_key:
                raise ValueError(
                    f"kid {key.kid!r} and kid {seen.kid!r} share the URL form {alias!r}; "
                    "a kid must name one key"
                )


def get_scrapi_router(retired_keys: list[_Key] | None = None) -> APIRouter:
    retired = load_retired_keys() if retired_keys is None else retired_keys
    router = APIRouter(tags=["scrapi"])

    def current_keys() -> list[_Key]:
        svc = get_service()
        current = _Key(svc.attestor.key_id, svc.authority_pubkey())
        return [current] + [k for k in retired if k.kid != current.kid or k.public_key != current.public_key]

    # Fail startup on an ambiguous set: the retired file plus the key signing now.
    check_aliases(current_keys())
    keys = current_keys

    any_withdrawn = any(k.withdrawn for k in retired)

    def _withdrawn_signer(receipt: bytes) -> _Key | None:
        """The withdrawn retired key whose ``kid`` this Receipt names, unless that key is the
        one signing now; ``None`` for no kid, an unknown or not-withdrawn kid. With a withdrawn
        key configured, a stored Receipt that cannot be decoded raises ``ReceiptReissueError``
        (it could be one that key signed), never served as stored."""
        if not any_withdrawn:
            return None
        decoded = _decode_cose_sign1(receipt)
        try:
            if decoded is None:
                raise ValueError("not a COSE_Sign1")
            protected = cbor2.loads(decoded[0])
            kid = protected.get(_COSE_KID_LABEL, _NO_KID)
        except (ValueError, AttributeError, cbor2.CBORDecodeError) as exc:
            raise ReceiptReissueError("the stored Receipt is malformed") from exc
        if kid is not _NO_KID and not isinstance(kid, bytes):  # present but mistyped, null included
            raise ReceiptReissueError("the stored Receipt is malformed")
        name = kid.decode("utf-8", errors="replace") if kid is not _NO_KID else None
        for key in retired:
            # The current key is looked up only for a withdrawn kid, so a Receipt that names
            # no withdrawn key is served without it.
            if key.withdrawn and key.kid == name and key.public_key != keys()[0].public_key:
                return key
        return None

    @router.get(
        "/entries/{entry_id}",
        response_class=Response,
        responses={200: {"content": {COSE_CONTENT_TYPE: {}}}, **_PROBLEMS},
    )
    def resolve_receipt(entry_id: str, request: Request) -> Response:
        """Resolve the Receipt for an EntryID (SCRAPI s2.4): 200 with the COSE Receipt,
        400 for an id that is not 64 hex, 404 when none exists (unknown, pruned by
        retention, or not a plain registration)."""
        eid = entry_id.lower()
        if len(eid) != 64 or any(c not in "0123456789abcdef" for c in eid):
            return _problem(400, "Bad Request", "the EntryID must be 64 hex characters")
        try:
            cached = get_service().get_public_receipt(eid)
        except (StoreUnavailable, WriterBusy) as exc:
            return _store_problem(exc)
        if cached is None:
            return _problem(404, "Not Found", "no Receipt exists for this EntryID")
        receipt = cached[0]
        try:
            withdrawn = _withdrawn_signer(receipt)
            if withdrawn is not None:
                receipt = get_service().reissue_public_receipt(
                    eid, receipt, cached[1], cached[2], withdrawn.public_key
                )
        except (StoreUnavailable, WriterBusy) as exc:
            return _store_problem(exc)
        except ReceiptReissueError as exc:
            return _problem(503, "Service Unavailable", str(exc), retry=True)
        except Exception:  # noqa: BLE001 - nothing unexpected here may leak detail or serve a suspect Receipt
            logger.exception("capsule-anchor#191: re-issue failed for %s", eid)
            return _problem(503, "Service Unavailable", "the Receipt cannot be re-issued; retry", retry=True)
        return Response(
            content=receipt,
            media_type=COSE_CONTENT_TYPE,
            headers={"Location": str(request.url)},
        )

    @router.get(
        "/.well-known/scitt-keys",
        response_class=Response,
        responses={200: {"content": {CBOR_CONTENT_TYPE: {}}}},
    )
    def key_set() -> Response:
        """The COSE Key Set of every key that signed or signs a Receipt (SCRAPI s2.1)."""
        return Response(
            content=cbor2.dumps([_cose_key(k) for k in keys()]),
            media_type=CBOR_CONTENT_TYPE,
            headers={"Cache-Control": KEY_CACHE_CONTROL},
        )

    @router.get(
        "/.well-known/scitt-keys/{kid}",
        response_class=Response,
        responses={200: {"content": {CBOR_CONTENT_TYPE: {}}}, **_PROBLEMS},
    )
    def one_key(kid: str) -> Response:
        """One COSE Key by the ``kid`` a Receipt carries (SCRAPI s2.2), as its text or
        unpadded base64url; 404 for an unknown kid."""
        key = _find_key(keys(), kid)
        if key is not None:
            return Response(
                content=cbor2.dumps(_cose_key(key)),
                media_type=CBOR_CONTENT_TYPE,
                headers={"Cache-Control": KEY_CACHE_CONTROL},
            )
        return _problem(404, "Not Found", "no key matches this kid")

    return router
