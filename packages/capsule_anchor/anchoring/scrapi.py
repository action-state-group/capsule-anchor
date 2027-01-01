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
from starlette.concurrency import run_in_threadpool

from .checkpoint_keys import ML_DSA_SIZES, ml_dsa_thumbprint
from .checkpoint_cose import parse_and_verify_checkpoint_cose
from .checkpoint_keys import KEY_HEADER, decode_key_header
from .router import (
    _POST_LIMITER,
    _submitter_rate_limit_ok,
    get_service,
    get_submitters,
)
from .service import (
    DuplicateCheckpointError,
    _receipt_asserts_continuity,
    checkpoint_statement_ids,
    MAX_STATEMENT_BYTES,
    CheckpointSignatureError,
    EntryConflictError,
    HeldCheckpointError,
    LogKeyMismatchError,
    NotACheckpointError,
    ReceiptKeyUnavailableError,
    ReceiptReissueError,
    RollbackError,
    _decode_cose_sign1,
)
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
    for code in (400, 401, 404, 409, 413, 429, 501, 503)
}

# COSE Key common parameters and the OKP / Ed25519 values (RFC 9052 s7, RFC 9053 s7).
_KTY, _KID = 1, 2
_OKP = 1
_CRV, _X = -1, -2
_ED25519 = 6
_NO_KID = object()  # a protected header without the kid label
_COSE_KID_LABEL = 4  # protected header label for a Receipt's kid (RFC 9052 s3.1)


_AKP = 7  # COSE_Key kty for an algorithm key pair (RFC 9964), carrying an ML-DSA key
_ALG = 3
_PUB = -1


@dataclass(frozen=True)
class _Key:
    """A Receipt verification key. ``kid`` is its text name: for an Ed25519 key the ``kid``
    the Receipt carries, UTF-8; for an ML-DSA key (``alg`` -49 or -50) the hex of the
    thumbprint ``kid_raw`` that the Receipt carries as raw bytes."""

    kid: str
    public_key: bytes
    withdrawn: bool = False
    alg: int | None = None
    kid_raw: bytes | None = None

    @property
    def kid_bytes(self) -> bytes:
        return self.kid_raw if self.kid_raw is not None else self.kid.encode("utf-8")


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
            alg = item.get("alg")
            pub = bytes.fromhex(item["public_key_hex"])
            withdrawn = item.get("withdrawn", False)
            # An ML-DSA entry names its thumbprint as ``kid_hex`` (the Receipt's kid is those
            # raw bytes); an Ed25519 entry names its text ``kid``.
            kid_raw = bytes.fromhex(item["kid_hex"]) if alg is not None else None
            kid = kid_raw.hex() if alg is not None else item["kid"]
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise ValueError(f"{RETIRED_KEYS_ENV}: bad entry {item!r}") from exc
        if alg is not None:
            sizes = ML_DSA_SIZES.get(alg)
            if sizes is None or len(pub) != sizes[0] or not kid_raw:
                raise ValueError(f"{RETIRED_KEYS_ENV}: bad entry {item!r}")
            # The kid a Receipt carries is the key's thumbprint: a typo here would leave the
            # entry matching nothing, so a withdrawn key would silently keep being served.
            # SHA-256 for ML-DSA-65, SHA-384 (the CNSA 2.0 profile) for ML-DSA-87: the hash this
            # witness signs the kid with (signing_key.py), so no other spelling ever matches.
            if kid_raw != ml_dsa_thumbprint(alg, pub, "sha256" if alg == -49 else "sha384"):
                raise ValueError(f"{RETIRED_KEYS_ENV}: kid_hex is not the key's COSE Key Thumbprint: {item!r}")
        elif not isinstance(kid, str) or not kid or len(pub) != 32:
            raise ValueError(f"{RETIRED_KEYS_ENV}: bad entry {item!r}")
        if not isinstance(withdrawn, bool):
            raise ValueError(f"{RETIRED_KEYS_ENV}: bad entry {item!r}")
        if any(k.kid == kid for k in keys):
            raise ValueError(f"{RETIRED_KEYS_ENV}: kid {kid!r} listed twice")
        keys.append(_Key(kid, pub, withdrawn, alg, kid_raw))
    return keys


def _cose_key(key: _Key) -> dict:
    if key.alg is not None:
        # An ML-DSA key: an AKP key naming its algorithm (RFC 9964 s6; a verifier checks the
        # key's alg against the Receipt's), with the thumbprint the Receipts carry as kid.
        return {_KTY: _AKP, _KID: key.kid_bytes, _ALG: key.alg, _PUB: key.public_key}
    # No alg (3): the label is optional, and a COSE_Key that names one verifies only that
    # algorithm (RFC 9052 s7.1), so naming either -8 or -19 would stop it verifying the other
    # generation of Receipts this witness has issued.
    return {
        _KTY: _OKP,
        _KID: key.kid.encode("utf-8"),
        _CRV: _ED25519,
        _X: key.public_key,
    }


def _entry_location(request: Request, entry_id: str) -> str:
    """The URL of ``GET /entries/{entry_id}`` as the caller reached this service. Behind a
    TLS-terminating proxy (Cloud Run) the request's own scheme is http, so ``X-Forwarded-Proto``
    (http or https only; the first value when a chain is listed) says which one the caller used
    (capsule-anchor#209). It changes only this header, never a decision."""
    forwarded = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
    url = request.url_for("resolve_receipt", entry_id=entry_id)
    return str(url.replace(scheme=forwarded)) if forwarded in ("http", "https") else str(url)


def _problem(status: int, title: str, detail: str, retry: bool = False) -> Response:
    headers = {"Retry-After": str(_RETRY_AFTER_S)} if retry else {}
    return Response(
        content=cbor2.dumps({-1: title, -2: detail}),
        status_code=status,
        media_type=PROBLEM_CONTENT_TYPE,
        headers=headers,
    )


#: The two values of ``CLL-Continuity-Reason`` on a 409, for a client to compare byte for byte.
REFUSAL_DOES_NOT_EXTEND = "the checkpoint does not extend what this witness holds"
REFUSAL_HELD_CHECKPOINT = "this witness holds this checkpoint from another statement of it"


def _refused(detail: str, reason: str) -> Response:
    response = _problem(409, "Conflict", detail)
    response.headers["CLL-Continuity-Reason"] = reason
    return response


def _store_problem(exc: Exception) -> Response:
    if isinstance(exc, WriterBusy):
        return _problem(429, "Too Many Requests", "the log is busy; retry", retry=True)
    return _problem(503, "Service Unavailable", "the log database is unavailable; retry", retry=True)


def _b64url(kid: str | bytes) -> str:
    raw = kid if isinstance(kid, bytes) else kid.encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _find_key(all_keys: list[_Key], requested: str) -> _Key | None:
    """The key whose ``kid`` text is ``requested``; only when none is, the key whose
    unpadded base64url form is. The text match comes first over every key, so a kid that
    happens to equal another kid's base64url form is never shadowed by it."""
    for key in all_keys:
        if key.kid == requested:
            return key
    for key in all_keys:
        if _b64url(key.kid_bytes) == requested:
            return key
    return None


def check_aliases(all_keys: list[_Key]) -> None:
    """Refuse a key set in which one URL names two keys: a kid listed twice with different
    keys, or one key's kid equal to another's base64url form (draft-ietf-scitt-scrapi-11
    section 2.2 forbids such a pair)."""
    owner: dict[str, _Key] = {}
    for key in all_keys:
        for alias in (key.kid, _b64url(key.kid_bytes)):
            seen = owner.setdefault(alias, key)
            if seen.kid != key.kid or seen.public_key != key.public_key:
                raise ValueError(
                    f"kid {key.kid!r} and kid {seen.kid!r} share the URL form {alias!r}; "
                    "a kid must name one key"
                )


def get_scrapi_router(retired_keys: list[_Key] | None = None) -> APIRouter:
    retired = load_retired_keys() if retired_keys is None else retired_keys
    router = APIRouter(tags=["scrapi"])

    def live_keys() -> list[_Key]:
        """The keys this witness signs Receipts with now: Ed25519, and each configured
        ML-DSA key (capsule-anchor#201)."""
        svc = get_service()
        current = _Key(svc.attestor.key_id, svc.authority_pubkey())
        mldsa = [_Key(k.kid.hex(), k.public_key, False, k.alg, k.kid) for k in svc.mldsa_receipt_keys()]
        return [current, *mldsa]

    def current_keys() -> list[_Key]:
        live = live_keys()
        return live + [
            k
            for k in retired
            if not any(k.kid == c.kid and k.public_key == c.public_key for c in live)
        ]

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
        for key in retired:
            # The current keys are looked up only for a withdrawn kid, so a Receipt that names
            # no withdrawn key is served without it.
            if (
                key.withdrawn
                and kid is not _NO_KID
                and key.kid_bytes == kid
                and not any(k.kid_bytes == kid and k.public_key == key.public_key for k in live_keys())
            ):
                return key
        return None

    @router.get(
        "/entries/{entry_id}",
        response_class=Response,
        responses={200: {"content": {COSE_CONTENT_TYPE: {}}}, **_PROBLEMS},
    )
    def resolve_receipt(entry_id: str, request: Request, alg: str | None = None) -> Response:
        """Resolve the Receipt for an EntryID (SCRAPI s2.4): 200 with the COSE Receipt,
        400 for an id that is not 64 hex, 404 when none exists (unknown, pruned by
        retention, or not a plain registration). By default the Ed25519 Receipt; with
        ``?alg=ML-DSA-65`` the ML-DSA-65 Receipt an opt-in registration issued (404 when
        none was). Nothing is signed by a read (capsule-anchor#201)."""
        eid = entry_id.lower()
        if len(eid) != 64 or any(c not in "0123456789abcdef" for c in eid):
            return _problem(400, "Bad Request", "the EntryID must be 64 hex characters")
        if alg not in (None, "Ed25519", "ML-DSA-65"):
            return _problem(400, "Bad Request", "alg must be Ed25519 or ML-DSA-65")
        try:
            svc = get_service()
            cached = svc.get_public_receipt(eid, -49) if alg == "ML-DSA-65" else svc.get_public_receipt(eid)
        except (StoreUnavailable, WriterBusy) as exc:
            return _store_problem(exc)
        if cached is None:
            return _problem(404, "Not Found", "no Receipt exists for this EntryID")
        if alg == "Ed25519" and get_service()._receipt_alg(cached[0]) not in (-8, -19):  # noqa: SLF001
            # A CNSA 2.0 checkpoint's only Receipt is ML-DSA-87 (POST /entries): never served as Ed25519.
            return _problem(404, "Not Found", "no Ed25519 Receipt exists for this EntryID")
        receipt, failure = _served_receipt(eid, cached)
        if failure is not None:
            return failure
        return Response(
            content=receipt,
            media_type=COSE_CONTENT_TYPE,
            headers={"Location": _entry_location(request, eid)},
        )

    def _served_receipt(eid: str, cached: tuple[bytes, int, int]) -> tuple[bytes, Response | None]:
        """The Receipt a read of ``eid`` serves: as stored, or re-signed at the same leaf when a
        withdrawn key signed it. Returns ``(receipt, None)`` or ``(b"", problem response)``."""
        receipt = cached[0]
        try:
            withdrawn = _withdrawn_signer(receipt)
            if withdrawn is not None:
                receipt = get_service().reissue_public_receipt(
                    eid, receipt, cached[1], cached[2], withdrawn.public_key
                )
        except (StoreUnavailable, WriterBusy) as exc:
            return b"", _store_problem(exc)
        except ReceiptReissueError as exc:
            return b"", _problem(503, "Service Unavailable", str(exc), retry=True)
        except Exception:  # noqa: BLE001 - nothing unexpected here may leak detail or serve a suspect Receipt
            logger.exception("capsule-anchor#191: re-issue failed for %s", eid)
            return b"", _problem(503, "Service Unavailable", "the Receipt cannot be re-issued; retry", retry=True)
        return receipt, None

    async def _registered(request: Request, service, body: bytes, result) -> Response:
        """The 201 for ``result``: its Receipt, where to read it, and why it asserts no continuity."""
        receipt, failure = await run_in_threadpool(
            _served_receipt, result.entry_hash, (result.receipt, result.leaf_index, result.tree_size)
        )
        if failure is not None:
            return failure
        headers = {"Location": _entry_location(request, result.entry_hash)}
        # A grade is set only by the registration that checks continuity (#211).
        if result.continuity_grade is not None:
            reason = service.continuity_reason(result, body)
        else:
            # A Receipt made under the setting keeps its assertion with the setting off.
            sig_digest = (checkpoint_statement_ids(body) or ("", ""))[1]
            asserted = _receipt_asserts_continuity(result.receipt, sig_digest)
            reason = None if asserted else "this endpoint asserts no continuity"
        if reason is not None:
            headers["CLL-Continuity-Reason"] = reason
        return Response(content=receipt, status_code=201, media_type=COSE_CONTENT_TYPE, headers=headers)

    @router.post(
        "/entries",
        response_class=Response,
        status_code=201,
        responses={
            201: {"content": {COSE_CONTENT_TYPE: {}}},
            **_PROBLEMS,
            403: {"content": {PROBLEM_CONTENT_TYPE: {}}, "description": "RFC 9290 concise problem details"},
        },
    )
    async def register_entry(request: Request) -> Response:
        """Register a checkpoint statement for its History anchor (SCRAPI s2.3,
        capsule-anchor#207). The body is the COSE_Sign1 CLL checkpoint statement exactly as
        signed, content type ``application/cose``. The entry is SHA-256 of those bytes (the
        anchor of interop profile v1 6.2.2) and the Receipt is returned with 201; posting the
        same bytes again returns the same Receipt. Checkpoint-only, signature verified under the
        issuer's resolved key as ``POST /checkpoints`` does (an enrolled log's pinned key, else
        the key the statement names), refused with 400 for anything else, 401 for a signature
        that does not verify, 403 (``log_key_mismatch``) for another key than the log id is held
        for and 409 for a fork or rewrite of a held log (both under
        ``CAPSULE_ANCHOR_ENTRIES_CHECKS=refuse``), 413 over the size cap, 429 over the rate limits, 409 when the
        bytes are held by a route that does not resolve publicly. Moves no log's checkpoint
        state; the Receipt reads back at ``GET /entries/{id}``.

        Under ``CAPSULE_ANCHOR_ENTRIES_CONTINUITY=on`` a checkpoint ``POST /checkpoints`` has not
        taken is checked and held as that route does (403 and 409 whatever the other settings say),
        its entry is SHA-256 of the statement with the unprotected header emptied, and its Receipt
        carries ``cll-continuity`` (#211)."""
        if (request.headers.get("content-type") or "").split(";")[0].strip().lower() != COSE_CONTENT_TYPE:
            return _problem(400, "Bad Request", f"the Content-Type must be {COSE_CONTENT_TYPE}")
        if not _POST_LIMITER.is_allowed():
            return _problem(429, "Too Many Requests", "rate limit exceeded; try again later", retry=True)
        declared = request.headers.get("content-length")
        if declared is not None and declared.isdigit() and int(declared) > MAX_STATEMENT_BYTES:
            return _problem(413, "Content Too Large", f"statement too large (max {MAX_STATEMENT_BYTES} bytes)")
        body = b""
        async for chunk in request.stream():
            body += chunk
            if len(body) > MAX_STATEMENT_BYTES:
                return _problem(413, "Content Too Large", f"statement too large (max {MAX_STATEMENT_BYTES} bytes)")
        if not body:
            return _problem(400, "Bad Request", "empty statement")
        service = get_service()
        try:
            repeated = await run_in_threadpool(service.entries_resubmission, body)
        except DuplicateCheckpointError as exc:
            return _problem(409, "Conflict", str(exc))
        except ReceiptKeyUnavailableError as exc:
            return _problem(501, "Not Implemented", str(exc))
        except ReceiptReissueError:
            return _problem(503, "Service Unavailable", "the Receipt cannot be re-issued; retry", retry=True)
        except (StoreUnavailable, WriterBusy) as exc:
            return _store_problem(exc)
        if repeated is not None:
            return await _registered(request, service, body, repeated)
        try:
            try:
                submitted_key = decode_key_header(request.headers.getlist(KEY_HEADER))
            except ValueError as exc:
                raise NotACheckpointError(str(exc)) from exc
            cp = parse_and_verify_checkpoint_cose(
                body, allowlist=get_submitters(), submitted_key=submitted_key
            )
        except NotACheckpointError as exc:
            return _problem(400, "Bad Request", str(exc))
        except CheckpointSignatureError as exc:
            return _problem(401, "Unauthorized", str(exc))
        if cp.get("grade") is not None:
            enrolled = get_submitters().get(cp.get("issuer", cp["log_id"]))
            if enrolled is not None and not _submitter_rate_limit_ok(
                enrolled.log_id, enrolled.rate_limit_per_min
            ):
                return _problem(
                    429, "Too Many Requests", "rate limit exceeded for this submitter; try again later", retry=True
                )
        try:
            result = await run_in_threadpool(service.register_entry, body, cp)
        except NotACheckpointError as exc:
            return _problem(400, "Bad Request", str(exc))
        except CheckpointSignatureError as exc:
            return _problem(401, "Unauthorized", str(exc))
        except LogKeyMismatchError as exc:
            return _problem(403, "Forbidden", f"log_key_mismatch: {exc}")
        except RollbackError as exc:
            return _refused(str(exc), REFUSAL_DOES_NOT_EXTEND)
        except HeldCheckpointError as exc:
            return _refused(str(exc), REFUSAL_HELD_CHECKPOINT)
        except (EntryConflictError, DuplicateCheckpointError) as exc:
            return _problem(409, "Conflict", str(exc))
        except ReceiptKeyUnavailableError as exc:
            return _problem(501, "Not Implemented", str(exc))
        except (StoreUnavailable, WriterBusy) as exc:
            return _store_problem(exc)
        return await _registered(request, service, body, result)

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
