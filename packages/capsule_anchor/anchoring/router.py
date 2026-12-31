"""FastAPI router for the anchoring subsystem (prefix ``/anchor``).

This subsystem IS the Action State **Transparency Service (TS)**: a SCITT-style
(RFC 9943) append-only transparency log over an RFC9162
(RFC6962) Certificate-Transparency Merkle tree, with an Ed25519 authority key.

Endpoints:
  --- Witness-host canonical surface (witness.agentactioncapsule.org) ---
  POST /checkpoints                     -> DEFAULT route: the checkpoint-only,
                                           checkpoint-AWARE witness surface (stage 2).
                                           Accepts a CLL CheckpointRecord verbatim,
                                           refuses anything else with a NAMED error,
                                           verifies its Ed25519 signature, and
                                           counter-signs -- see
                                           AnchorerService.witness_checkpoint. Also
                                           remembers, per log_id, the last checkpoint
                                           accepted, so a checkpoint carrying an
                                           optional consistency_proof is graded
                                           first-seen / registered / continuity-
                                           witnessed and refused (409) on a fork or
                                           rewritten-tree mismatch -- absence of the
                                           proof is never refused. This is the only
                                           route a default capsule-emit client ever
                                           calls.
  GET  /checkpoints/{log_id}            -> read-only resolve: any equivocation
                                           flagged for log_id, to anyone; the LAST
                                           checkpoint witnessed for it (claims +
                                           receipt evidence + countersign grade) only
                                           to a read signed with the log's own key
                                           (capsule-anchor#110, checkpoint_read.py)
                                           (200 present / 403 wrongly signed / 404
                                           never witnessed).
  POST /register                        -> EXPLICIT OPT-IN route: per-record digest
                                           registration -> full SCITT Receipt (the
                                           plain-SCITT-interop case). Identical
                                           behavior to the legacy /v1/digest route --
                                           NEVER called by any default client path.

  --- Legacy routes (kept for existing callers registered against anchor.aac) ---
  POST /anchor/anchor                 -> sign a root + append to log
  GET  /anchor/countersigned-root     -> fetch a stored CountersignedRoot
  GET  /anchor/transparency-log       -> append-only log feed (for monitors),
                                         paged: at most 1000 entries per response,
                                         Link rel="next" while more remain
  POST /anchor/inclusion-proof        -> build a Merkle inclusion proof
  POST /anchor/verify-inclusion       -> verify an inclusion proof

  --- SCITT Transparency Service (TS) ---
  POST /transparency/register-statement -> register a SCITT Signed Statement
                                           (COSE_Sign1) and issue a COSE Receipt.
                                           Also the checkpoint WITNESS surface: a
                                           statement whose payload self-declares
                                           artifact_type: mmr-checkpoint is
                                           auto-recognized here (no new route) --
                                           only a log's FIRST checkpoint is taken
                                           (its key_id is unverified); see
                                           AnchorerService._check_checkpoint_consistency.
  GET  /transparency/statements         -> discovery mechanism 2: resolve every
                                           statement registered under a CWT `subject`
                                           claim (e.g. a judged/cited mesh node's key)
                                           to its receipt + claimed payload digest.
                                           Purely a read; verifies nothing -- see
                                           AnchorerService.get_statements_by_subject.
  POST /v1/digest                       -> legacy alias of /register: register a
                                           capsule_id digest, issue a Receipt.
  GET  /v1/inclusion/{capsule_id}       -> read-only resolve: capsule_id -> inclusion
                                           proof + Receipt (200 present / 404 absent)

  --- CT monitor routes (Phase 4) ---
  GET  /anchor/sth                    -> current signed tree head (docs/verify-sth.md)
  GET  /anchor/inclusion-proof-ct     -> CT inclusion proof for a log entry
  GET  /anchor/consistency-proof      -> RFC6962 consistency proof between sizes
  GET  /anchor/log-pubkey             -> the log's public key (out-of-band pin)
  GET  /anchor/authority-pubkey       -> permanent alias of /anchor/log-pubkey,
                                         same body, kept for existing callers

  --- Public-log rail (Rekor by default; off unless CAPSULE_ANCHOR_PUBLIC_LOG=rekor) ---
  GET  /anchor/public-log/latest       -> most recent STH published to the external
                                           log, 404 if disabled or nothing published yet
  GET  /anchor/public-log/entries      -> publication history (?since=<tree_size>),
                                           always 200 (possibly empty)

One signing root: the authority Ed25519 key signs all STHs, COSE Receipts,
and countersigned roots.  The public key is exposed at ``/.well-known/did.json``
(no sign-oracle endpoint is provided).

Privacy is enforced at the ROUTE level, not the host level: both /checkpoints and
/register are always reachable on the same witness-host deployment -- there is no
WITNESS_ONLY host gate (superseded; see CHANGELOG). What keeps the default egress
checkpoint-only is (a) /checkpoints' own named-rejection policy (anything that
isn't a CLL checkpoint is refused before any signature check or log write) and
(b) the CLIENT (capsule-emit) never calling /register from its default emit()
path -- pinned there by a no-egress CI test, mirroring the existing "default emit
never imports the checkpoint subpackage" test.
"""

from __future__ import annotations

import base64
import collections
import hashlib
import json
import threading
import time
import urllib.parse

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel

from capsule_anchor.contracts.types import (
    AnchorReceipt,
    CountersignedRoot,
    MerkleProof,
    TransparencyLogEntry,
)

from capsule_anchor.public_log import augment_receipt_with_public_log

from .checkpoint_cose import (
    is_sub_log_id,
    issuer_of,
    log_key,
    parse_and_verify_checkpoint_cose,
    screen_statement,
)
from .checkpoint_read import READ_SIGNATURE_HEADER, READ_TIME_HEADER, ReadRefused, verify_read
from .checkpoint_json import CLL_CHECKPOINT_JSON_CONTENT_TYPE, parse_and_verify_checkpoint_json
from .checkpoint_keys import KEY_HEADER, decode_key_header, ml_dsa_thumbprint
from .service import (
    MAX_STATEMENT_BYTES,
    AnchorerService,
    CheckpointPayloadError,
    CheckpointSignatureError,
    ConsistencyProofRequiredError,
    ContinuityMismatchError,
    DuplicateCheckpointError,
    LogKeyMismatchError,
    NotACheckpointError,
    ReceiptAlgError,
    ReceiptKeyUnavailableError,
    ReceiptReissueError,
    RollbackError,
    SubjectRefusedError,
)
from .submitters import WIRE_FORM_COSE_SIGN1, SubmitterAllowlist


class _SlidingWindowLimiter:
    """Thread-safe sliding-window rate limiter (no external deps).

    Tracks call timestamps in a deque per key (IP or "global"). A call is
    allowed when fewer than ``max_calls`` have been made in the last
    ``window_s`` seconds; rejected calls do NOT count against the window.

    Note: in a Cloud Run deployment with multiple instances, this limiter is
    per-instance. For cluster-wide enforcement use Cloud Armor / API Gateway.
    """

    def __init__(self, max_calls: int, window_s: float) -> None:
        self._max = max_calls
        self._window = window_s
        self._windows: dict[str, collections.deque] = {}
        self._lock = threading.Lock()

    def is_allowed(self, key: str = "global") -> bool:
        now = time.monotonic()
        with self._lock:
            dq = self._windows.setdefault(key, collections.deque())
            cutoff = now - self._window
            while dq and dq[0] < cutoff:
                dq.popleft()
            if len(dq) >= self._max:
                return False
            dq.append(now)
            return True


#: Most entries one ``GET /anchor/transparency-log`` response carries, and the
#: page size when the caller sends no ``limit``. Before capsule-anchor#133 the
#: route returned the whole log (about 54,000 entries) in one response.
TRANSPARENCY_LOG_PAGE_MAX = 1000

# 300 POST submissions per minute globally (5/s average).
# Digest-only endpoint is the primary surface; register-statement shares the budget.
_POST_LIMITER = _SlidingWindowLimiter(max_calls=300, window_s=60.0)

#: Every limiter's window is 60 seconds, so a caller that waits this long finds room
#: unless others have filled it (capsule-anchor#109: overload answers 429 + Retry-After).
_RATE_LIMITED = {"Retry-After": "60"}

# Shared anchorer; replaced by configure_service() in the app factory.
_SERVICE = AnchorerService()

# Enrolled external checkpoint submitters (log_id -> pinned key); empty by
# default (no gate on any log_id) -- replaced by configure_submitters() in
# the app factory. See submitters.py for what "enrolled" changes.
_SUBMITTERS = SubmitterAllowlist()

# Per-submitter-identity sliding-window limiters, keyed by log_id, built
# lazily from each enrolled entry's own rate_limit_per_min -- separate from
# and in ADDITION to the global _POST_LIMITER above (an enrolled submitter's
# traffic is bounded by both).
_SUBMITTER_LIMITERS: dict[str, _SlidingWindowLimiter] = {}
_SUBMITTER_LIMITERS_LOCK = threading.Lock()


def get_service() -> AnchorerService:
    return _SERVICE


def configure_service(service: AnchorerService) -> None:
    """Install a durable-backed anchorer (called by the app factory from config)."""
    global _SERVICE
    _SERVICE = service


# The active public-log publisher, or None when
# CAPSULE_ANCHOR_PUBLIC_LOG=none (the default) -- installed by the app
# factory. Absence means the surfacing endpoints below answer 404/empty and
# the checkpoint stamp never carries a ``public_log`` key.
_PUBLIC_LOG_PUBLISHER = None


def get_public_log_publisher():
    return _PUBLIC_LOG_PUBLISHER


def _public_log_receipt_json(row: dict) -> dict:
    """Persisted receipt row -> JSON-friendly dict for the surfacing GETs.

    ``raw_response`` is stored as a JSON string (the backend's own response
    shape, e.g. Rekor's ``{uuid, logIndex, ...}``); parse it back so callers
    get a real nested object instead of a stringified one.
    """
    out = dict(row)
    try:
        out["raw_response"] = json.loads(row["raw_response"])
    except (TypeError, ValueError):
        pass
    return out



def configure_public_log_publisher(publisher) -> None:
    """Install the active public-log publisher (called by the app factory)."""
    global _PUBLIC_LOG_PUBLISHER
    _PUBLIC_LOG_PUBLISHER = publisher


def _read_key(entry, owner, key_headers: list[str]) -> tuple[bytes | None, int | None]:
    """The ``(public key, ML-DSA alg)`` a signed read is checked under: the
    pinned key of an enrolled log, else the key the log is bound to. A bound
    ML-DSA log stores only a thumbprint, so the reader sends the key and it
    must match. ``(None, None)`` when nothing usable is held."""
    try:
        sent = decode_key_header(key_headers)
    except ValueError:
        return None, None
    if entry is not None:
        if sent is not None and sent != entry.pubkey:
            return None, None
        return entry.pubkey, entry.alg
    if owner is None:
        return None, None
    key_id, alg = owner
    if alg is None:
        return (bytes.fromhex(key_id), None) if sent is None else (None, None)
    # The stored kid's width names the log's hash: 48 bytes is the CNSA 2.0 SHA-384 thumbprint.
    hash_name = "sha384" if len(key_id) == 96 else "sha256"
    if sent is None or ml_dsa_thumbprint(alg, sent, hash_name).hex() != key_id:
        return None, None
    return sent, alg


def get_submitters() -> SubmitterAllowlist:
    return _SUBMITTERS


def configure_submitters(allowlist: SubmitterAllowlist) -> None:
    """Install the enrolled-submitter allowlist (called by the app factory).

    Also resets the per-submitter limiter cache -- a stale limiter from a
    PREVIOUS allowlist (e.g. between test runs) must never be reused against
    a differently-configured entry.
    """
    global _SUBMITTERS
    _SUBMITTERS = allowlist
    with _SUBMITTER_LIMITERS_LOCK:
        _SUBMITTER_LIMITERS.clear()


def _submitter_rate_limit_ok(log_id: str, max_calls: int) -> bool:
    with _SUBMITTER_LIMITERS_LOCK:
        limiter = _SUBMITTER_LIMITERS.get(log_id)
        if limiter is None:
            limiter = _SlidingWindowLimiter(max_calls=max_calls, window_s=60.0)
            _SUBMITTER_LIMITERS[log_id] = limiter
    return limiter.is_allowed(log_id)


class AnchorRequest(BaseModel):
    tenant_id: str
    root_hash: str
    seq_from: int
    seq_to: int
    # Phase 3 (tail-add): optional capsule binding so the `gopher verify` CLI
    # can ask "where in the public log was capsule <id> anchored?". Anchored
    # values are stored on the TransparencyLogEntry's payload alongside the
    # countersigned root; existing callers may omit it (default None).
    capsule_id: str | None = None


class InclusionProofRequest(BaseModel):
    leaf_hashes: list[str]
    index: int


class VerifyInclusionRequest(BaseModel):
    proof: MerkleProof
    anchored_root_hash: str | None = None


#: The request header that opts a registration in to an ML-DSA Receipt (capsule-anchor#201).
RECEIPT_ALG_HEADER = "Receipt-Alg"


def requested_receipt_alg(request: Request) -> int | None:
    """The COSE alg a registration asks its Receipt to be signed under: ``-49`` for
    ``Receipt-Alg: ML-DSA-65``, ``None`` for no header or ``Ed25519`` (the default).
    Any other value is a 400, never ignored, so no caller gets a different algorithm than
    the one it named."""
    values = request.headers.getlist(RECEIPT_ALG_HEADER)
    if not values:
        return None
    if len(values) != 1:
        raise HTTPException(status_code=400, detail=f"send exactly one {RECEIPT_ALG_HEADER} header")
    value = values[0].strip()
    if value == "ML-DSA-65":
        return -49
    if value == "Ed25519":
        return None
    raise HTTPException(
        status_code=400, detail=f"{RECEIPT_ALG_HEADER} must be ML-DSA-65 or Ed25519"
    )


def receipt_alg_http_error(exc: Exception) -> HTTPException:
    """The HTTP form of a Receipt algorithm refusal from the service."""
    if isinstance(exc, ReceiptAlgError):
        return HTTPException(status_code=400, detail=str(exc))
    if isinstance(exc, ReceiptKeyUnavailableError):
        return HTTPException(status_code=501, detail=str(exc))
    return HTTPException(status_code=503, detail=str(exc))


class RegisterStatementRequest(BaseModel):
    """SCITT Signed Statement to register with the Transparency Service.

    ``signed_statement_b64`` is the base64 of a COSE_Sign1 (CBOR) Signed
    Statement. (We accept base64-in-JSON rather than a raw ``application/cose``
    body so the same convention round-trips request AND response.)
    """

    signed_statement_b64: str


class DigestRequest(BaseModel):
    """Simple digest registration — the capsule-emit default surface.

    ``capsule_id`` is a 64-character lowercase hex string representing a
    32-byte SHA-256 digest. The service derives deterministic statement bytes
    (``bytes.fromhex(capsule_id)``), registers them through the SAME CT log
    code path as ``/transparency/register-statement``, and returns the same
    COSE Receipt shape so offline verify works identically.
    """

    capsule_id: str


class CheckpointWitnessInfo(BaseModel):
    """Witness outcome for a submitted ``mmr-checkpoint`` statement.

    ``status`` is ``"first-seen"`` (unknown ``log_id`` -- nothing to be
    consistent with; no continuity is implied) or ``"already-registered"``
    (idempotent resubmission of a previously-accepted checkpoint). A later
    checkpoint for a ``log_id`` this witness already holds is refused (409):
    this path takes only a log's first checkpoint (capsule-anchor#110).
    """

    log_id: str
    key_id: str
    mmr_root: str
    mmr_size: int
    prev_size: int
    timestamp: str
    status: str


class RegisterStatementResponse(BaseModel):
    """COSE Receipt issued by the Transparency Service for a Signed Statement.

    ``receipt_b64`` is the base64 of the COSE Receipt (COSE_Sign1, CBOR tag 18)
    over the RFC9162 CT log. ``entry_hash`` is the CT-log entry hash;
    ``entry_hash_scheme`` signals how it was derived: ``"sig_structure"``
    (``SHA256`` of the RFC9052 Sig_structure -- malleability-immune, the
    default for a parseable COSE_Sign1 with an embedded payload) or
    ``"legacy"`` (``SHA256`` of the raw submitted bytes -- unchanged behavior
    for non-COSE_Sign1 input, e.g. the ``/v1/digest`` surface, and for any
    statement matched via the entry_hash migration's dual-lookup window). See
    the README's Entry identifier derivation section.

    ``checkpoint_witness`` is populated only when the statement self-declared
    ``artifact_type: mmr-checkpoint``; ``None`` for every other statement.

    ``subject`` echoes the CWT ``sub`` claim (RFC 9597) the statement carried,
    if any -- ``None`` for a statement that declared no subject (unindexed;
    see ``GET /transparency/statements``). Never authenticated: the witness
    stores what was claimed, it never verifies who signed it.
    """

    receipt_b64: str
    entry_hash: str
    entry_hash_scheme: str
    leaf_index: int
    tree_size: int
    checkpoint_witness: CheckpointWitnessInfo | None = None
    subject: str | None = None


class WitnessSubjectEntry(BaseModel):
    """One statement registered under a queried ``subject``.

    ``capsule_id_digest`` is what this service kept of the statement's
    payload, and ``payload_form`` says which (``payload_policy``):

    - ``"digest"``: the statement was made over a hash (RFC 9943 6.2
      ``payload_hash_alg``, or a 32-byte ``capsule_id`` under the AAC
      capsule-id content type), so this is the payload as submitted -- for an
      adjudication-witness registration, the sealed adjudication capsule's
      ``capsule_id``, letting the caller fetch the actual record through a
      mesh evidence door.
    - ``"sha256"`` (the default for any other payload): the payload was stored
      detached; this is its SHA-256. Re-checking the statement's signature
      needs the payload from its issuer.
    - ``"embedded"``: the operator keeps embedded payloads up to a cap, and
      this is the payload as submitted.
    - ``None``: a row stored before this policy (the payload as submitted).

    ``capsule_id_digest`` is ``None`` if the statement carried no payload (a
    detached-payload submission).
    """

    entry_hash: str
    capsule_id_digest: str | None
    payload_form: str | None = None
    receipt_b64: str
    leaf_index: int
    tree_size: int


class WitnessSubjectResponse(BaseModel):
    """``GET /transparency/statements?subject=<key>``: every statement
    registered under ``subject``, oldest-claim-first is NOT guaranteed
    (see ``AnchorerService.get_statements_by_subject`` -- ordered by
    ``entry_hash`` for determinism, not registration time).

    Empty ``entries`` is a legitimate answer for a subject nothing was ever
    registered under -- not an error, and not a 404: the witness holds an
    open, append-only index, and "nothing yet" is exactly what querying it
    before any registration looks like.

    This endpoint verifies nothing. Every entry here is an UNAUTHENTICATED
    claim from whoever registered it -- the witness is a witness, not a
    judge. A caller must fetch the actual record (via ``capsule_id_digest``,
    through the mesh's own evidence-door surface) and independently verify
    it before trusting anything about it.
    """

    subject: str
    entries: list[WitnessSubjectEntry]


class InclusionResolveResponse(BaseModel):
    """Read-only resolve of a ``capsule_id`` to its CT-log inclusion evidence.

    Returned by ``GET /v1/inclusion/{capsule_id}``. ``entry_hash`` is
    ``SHA256(bytes.fromhex(capsule_id)).hex()`` — the CT-log entry hash whose
    RFC6962 leaf is ``SHA256(0x00 || entry_hash_bytes)``. The fields let a
    relying party verify offline: ``verify_receipt(receipt, leaf_entry_hex=
    entry_hash, log_public_key_pem=…)`` reconstructs ``root_hash`` and checks
    the authority signature, and the ``audit_path`` folds to the same root.
    """

    capsule_id: str
    entry_hash: str
    leaf_index: int
    tree_size: int
    leaf_hash: str
    audit_path: list[str]
    root_hash: str
    receipt_b64: str


class CheckpointStampResponse(BaseModel):
    """The stamp the witness issues for a registered CLL checkpoint.

    Same COSE Receipt shape as every other registration surface here.
    ``entry_hash`` is ``SHA256(bytes.fromhex(digest))`` where ``digest`` is
    ``SHA256`` of the checkpoint's own canonical signing body (``v, kind,
    log_id, mmr_size, root, prev_size, prev_root, key_id, timestamp``,
    sorted-key compact JSON) — any relying party who holds the checkpoint
    record can recompute ``entry_hash`` independently and doesn't need to
    trust this response's claim of it.

    Inclusion is verified under the accepted witness key; the receipt signs
    the log root, not a clock. The receipt's protected header also carries
    `iat` (this witness's own registration clock) and `grade`, both SIGNED.

    ``continuity_grade`` is this witness's OWN per-``log_id`` continuity
    claim (stage 2) -- one of
    exactly three values, never bare "witnessed": ``"first-seen"`` (unknown
    ``log_id``, nothing to be consistent with), ``"registered"`` (known
    ``log_id`` but no ``consistency_proof`` was submitted -- registration
    only, never refused for its absence), or ``"continuity-witnessed"``
    (known ``log_id``, BOTH the prev-equality and consistency-proof checks
    passed against this witness's own last-accepted checkpoint; a checkpoint
    whose log did not grow carries no proof). For a COSE checkpoint the
    receipt's protected header carries ``cll-continuity`` (label -65538,
    ``[status, Sig_structure digest]``, CLL -04): status 1 for
    ``"continuity-witnessed"``, status 0 for a log's first checkpoint
    (``"first-seen"`` with ``prev_size`` 0). Every other receipt omits it, as
    does a copy of an earlier checkpoint signed again -- see
    ``AnchorerService._check_checkpoint_continuity``. A
    mismatch on either check is never returned here: it is refused with
    **409** before any signature (see ``ContinuityMismatchError``), body
    carrying this witness's own last-accepted ``(mmr_size, root)``.

    ``grade`` is populated only when ``log_id`` is an ENROLLED submitter
    (``submitters.py``): ``"mmr-verified"`` for a native CLL log, or
    ``"observed-only"`` for a foreign accumulator this witness does not
    independently verify -- it checked the signature under the pinned key,
    then registered and timestamped the submitted commitment. ``grade`` is
    the label signed into ``receipt_b64``: resubmitting a checkpoint whose
    receipt was issued before the rename returns that receipt and its
    original ``"countersigned-observed"``, which means the same as
    ``"observed-only"``. ``None`` for every non-enrolled ``log_id``, same
    as before enrollment existed; never presented as equivalent to either
    grade. Distinct from ``continuity_grade`` above: this describes the
    SUBMITTER's own accumulator credibility, not this witness's chain-tip
    check.

    ``public_log`` is present only when an
    external public log (Rekor by default) has ALREADY published an STH
    covering this checkpoint's ``tree_size`` at response time -- ``None`` on
    every fresh registration (the scheduled publisher runs on its own
    interval, never inline here) and on any resubmission not yet covered.
    ``{backend, uuid, log_index, sth_tree_size}`` -- content-free coordinates
    into the external log. The receipt's COSE bytes carry the SAME evidence
    in their UNPROTECTED header (label 397) when present; the PROTECTED
    content and signature are never affected -- see
    ``public_log.receipt_augment``.
    """

    receipt_b64: str
    entry_hash: str
    entry_hash_scheme: str
    leaf_index: int
    tree_size: int
    grade: str | None = None
    continuity_grade: str | None = None
    #: Why the Receipt carries no ``cll-continuity``; ``None`` when it does.
    continuity_reason: str | None = None
    public_log: dict | None = None


class CheckpointEquivocationSighting(BaseModel):
    """One side (first-seen or conflicting) of a flagged equivocation."""

    root: str
    entry_hash: str
    timestamp: str


class CheckpointEquivocation(BaseModel):
    """A fork attempt: two DIFFERENT roots witnessed for the SAME
    (``log_id``, ``mmr_size``) position. ``first`` is the record this
    witness preserved (never overwritten); ``conflicting`` is the later
    submission that collided with it."""

    mmr_size: int
    first: CheckpointEquivocationSighting
    conflicting: CheckpointEquivocationSighting


class CheckpointEquivocationsResponse(BaseModel):
    """``GET /checkpoints/{log_id}`` for an UNSIGNED read (ruling u226,
    capsule-anchor#110): the log's flagged equivocations only. Size, root,
    time and receipt answer only a read signed with the log's own key."""

    log_id: str
    equivocations: list[CheckpointEquivocation]


class CheckpointUnproven(BaseModel):
    """A checkpoint registered for a log without a consistency proof: the
    witness did not check that it continues the earlier log."""

    mmr_size: int
    root: str
    timestamp: str
    entry_hash: str


class CheckpointUnprovenOnlyResponse(BaseModel):
    """A signed read of a log this witness holds no proven checkpoint of."""

    log_id: str
    equivocations: list[CheckpointEquivocation]
    unproven: list[CheckpointUnproven]


class CheckpointReadBackResponse(BaseModel):
    """``GET /checkpoints/{log_id}``: the last checkpoint witnessed for
    ``log_id``, plus every equivocation flagged for it.

    Same claims/evidence shape as ``CheckpointStampResponse`` (the response
    to the original ``POST``), so a watcher that only has ``log_id`` can
    fetch what ``#34``'s fetch step and ``#32``'s watcher need: the stored
    checkpoint bytes/claims AND the countersign ``grade`` -- neither of
    which the stateless POST response alone makes queryable later.

    ``equivocations`` is empty for a ``log_id`` that has never had two
    conflicting roots witnessed at the same position -- non-empty is the
    loud surface backing the "the log cannot equivocate" launch claim; see
    the module docstring's scope line (detect-and-surface here, refusing
    the write is a stage-2 follow-up).
    """

    log_id: str
    mmr_size: int
    root: str
    prev_size: int
    prev_root: str
    key_id: str
    timestamp: str
    grade: str | None
    receipt_b64: str
    entry_hash: str
    entry_hash_scheme: str
    leaf_index: int
    tree_size: int
    equivocations: list[CheckpointEquivocation]
    continuity_grade: str | None = None
    #: Checkpoints registered without a consistency proof (policy ``warn`` or
    #: ``off``), never the state above.
    unproven: list[CheckpointUnproven] = []
    #: For an ML-DSA record: its public key, unpadded base64url, as stored when the record was
    #: registered (not the key that authenticates this read); ``null`` for an Ed25519 record
    #: (``key_id`` is the key) and for a record registered before keys were kept (#197).
    key_b64url: str | None = None


def _stored_key_b64url(svc, record: dict) -> str | None:
    """The ML-DSA key stored for this record's own ``key_id`` and ``key_alg``, never the key
    that authenticates the read (they differ after an enrollment rotation)."""
    if record.get("key_alg") not in (-49, -50):
        return None
    try:
        held = svc.get_checkpoint_key(record["key_id"])
    except ValueError:
        return None
    return None if held is None else base64.urlsafe_b64encode(held[1]).rstrip(b"=").decode("ascii")


def get_router() -> APIRouter:
    router = APIRouter(prefix="/anchor", tags=["anchoring"])

    @router.post("/anchor", response_model=AnchorReceipt)
    def anchor(req: AnchorRequest) -> AnchorReceipt:
        return get_service().anchor(
            req.tenant_id,
            req.root_hash,
            (req.seq_from, req.seq_to),
            capsule_id=req.capsule_id,
        )

    @router.get("/countersigned-root", response_model=CountersignedRoot)
    def countersigned_root(tenant_id: str, root_hash: str) -> CountersignedRoot:
        cs = get_service().get_countersigned_root(tenant_id, root_hash)
        if cs is None:
            raise HTTPException(status_code=404, detail="no countersigned root")
        return cs

    @router.get("/transparency-log", response_model=list[TransparencyLogEntry])
    def transparency_log(
        response: Response,
        after_index: int = 0,
        capsule_id: str | None = None,
        limit: int | None = None,
    ) -> list[TransparencyLogEntry]:
        """Append-only log feed (for monitors), one page per response.

        Returns entries with ``log_index >= after_index`` in index order, at
        most ``limit`` of them: ``limit`` defaults to, and is clamped to,
        ``TRANSPARENCY_LOG_PAGE_MAX``; 0 or less is 400. When more entries
        remain, a ``Link: <?after_index=K&limit=L>; rel="next"`` header names
        the next page, a query-only reference that resolves against this
        request's own path (RFC 8288, RFC 3986 section 5.2). Follow ``next``
        until it is absent: the reader is then at the tip as of that read,
        and later entries are read from the last ``log_index + 1``
        (capsule-anchor#133).

        When ``capsule_id`` is supplied, return only entries bound to that
        capsule (Phase 3 — used by the ``gopher verify`` CLI to surface
        "this capsule was anchored at <timestamp> in batch <N>"), paged the
        same way; the ``next`` link keeps the filter.
        """
        if limit is None:
            limit = TRANSPARENCY_LOG_PAGE_MAX
        elif limit <= 0:
            raise HTTPException(status_code=400, detail="limit must be >= 1")
        limit = min(limit, TRANSPARENCY_LOG_PAGE_MAX)
        svc = get_service()
        # One row past the page tells whether a next page exists.
        if capsule_id is not None:
            entries = svc.transparency_log_for_capsule(capsule_id, after_index, limit + 1)
        else:
            entries = svc.transparency_log(after_index, limit + 1)
        if len(entries) > limit:
            entries = entries[:limit]
            query = {"after_index": entries[-1].log_index + 1, "limit": limit}
            if capsule_id is not None:
                query["capsule_id"] = capsule_id
            response.headers["Link"] = f'<?{urllib.parse.urlencode(query)}>; rel="next"'
        return entries

    @router.post("/inclusion-proof", response_model=MerkleProof)
    def inclusion_proof(req: InclusionProofRequest) -> MerkleProof:
        try:
            return get_service().inclusion_proof(req.leaf_hashes, req.index)
        except IndexError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.post("/verify-inclusion")
    def verify_inclusion(req: VerifyInclusionRequest) -> dict[str, bool]:
        ok = get_service().verify_inclusion(req.proof, req.anchored_root_hash)
        return {"valid": ok}

    # --- CT monitor routes (Phase 4) ----------------------------------------

    from .service import ConsistencyProof, InclusionProof, SignedTreeHead

    @router.get("/sth", response_model=SignedTreeHead)
    def sth() -> SignedTreeHead:
        """Current signed tree head of the RFC 6962 tree.

        Ed25519 over sorted, compact JSON of ``root_hash``, ``timestamp`` (given
        as ``signed_timestamp``) and ``tree_size``; not the RFC 6962
        ``TreeHeadSignature`` structure (docs/verify-sth.md).

        Returns 503 when the log is empty (no STH can be produced yet).
        """
        svc = get_service()
        s = svc.get_sth()
        if s.tree_size == 0:
            raise HTTPException(status_code=503, detail="log is empty; no STH available yet")
        return s

    @router.get("/inclusion-proof-ct", response_model=InclusionProof)
    def inclusion_proof_ct(leaf_index: int, tree_size: int | None = None) -> InclusionProof:
        """RFC6962 inclusion proof for log entry ``leaf_index``.

        ``tree_size`` defaults to the current log size. Returns 400 on invalid
        params, 404 when out of range.
        """
        if leaf_index < 0:
            raise HTTPException(status_code=400, detail="leaf_index must be >= 0")
        if tree_size is not None and tree_size <= 0:
            raise HTTPException(status_code=400, detail="tree_size must be > 0")
        svc = get_service()
        try:
            return svc.inclusion_proof_ct(leaf_index, tree_size)
        except IndexError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @router.get("/consistency-proof", response_model=ConsistencyProof)
    def consistency_proof(old_size: int, new_size: int) -> ConsistencyProof:
        """RFC6962 consistency proof between two tree sizes.

        Returns 400 when sizes are invalid (negative, old > new) or out of
        range for the current log.
        """
        if old_size < 0 or new_size < 0:
            raise HTTPException(status_code=400, detail="sizes must be >= 0")
        if old_size > new_size:
            raise HTTPException(status_code=400, detail="old_size must be <= new_size")
        svc = get_service()
        try:
            return svc.consistency_proof(old_size, new_size)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # --- Log public key (/log-pubkey, canonical; /authority-pubkey, alias) -----
    # Both routes share this one body builder so the two paths can never drift
    # apart (the same pattern as /register and /v1/digest).
    def _log_pubkey_body() -> dict[str, str]:
        svc = get_service()
        return {"pubkey_hex": svc.authority_pubkey().hex(), "key_id": svc.attestor.key_id}

    @router.get("/log-pubkey")
    def log_pubkey() -> dict[str, str]:
        """The log's public key for out-of-band monitor pinning.

        Returns ``pubkey_hex`` (raw 32-byte Ed25519 key as lowercase hex) and
        ``key_id`` (first 16 hex chars of ``sha256(pubkey)`` -- the SAME
        derivation used for ``Signature.key_id``, so this value always matches
        the key_id a relying party sees on a JSON ``Signature`` object: an STH,
        an ``/anchor/anchor`` receipt, a transparency-log entry).

        (An ML-DSA Receipt, issued only on request or for a CNSA 2.0 checkpoint, names its own key
        by the raw COSE Key Thumbprint as ``kid``; that key is in ``/.well-known/scitt-keys``.)

        An Ed25519 COSE Receipt names the same ``key_id`` in its protected ``kid`` (4)
        since capsule-anchor#104 (RFC 9943 Section 6); receipts issued before
        that carry no ``kid``. Either way a relying party takes the key itself
        from HERE (or from ``/.well-known/did.json``), never from the receipt,
        and for a receipt without ``kid`` tries each published key across a
        rotation boundary. A retired key is in ``/.well-known/scitt-keys``,
        not here.

        The monitor provisions this out-of-band and uses it to independently
        verify every STH signature -- this is what decouples the monitor from
        trusting the log's own claims.
        """
        return _log_pubkey_body()

    @router.get("/authority-pubkey")
    def authority_pubkey() -> dict[str, str]:
        """Permanent alias of ``GET /anchor/log-pubkey``: the same body, kept
        for existing callers. New callers use ``/anchor/log-pubkey``."""
        return _log_pubkey_body()

    # --- external public-log rail (Rekor by default) --
    @router.get("/public-log/latest")
    def public_log_latest() -> dict:
        """Most recently persisted external-public-log receipt plus the STH
        it covers. **404** when the rail is disabled (``CAPSULE_ANCHOR_PUBLIC_LOG=none``,
        the default) or enabled but nothing has published yet (a fresh
        instance, before the first scheduled publish interval elapses).
        """
        publisher = get_public_log_publisher()
        if publisher is None:
            raise HTTPException(status_code=404, detail="public log rail is not enabled")
        latest = get_service()._store.get_latest_public_log_receipt(publisher.backend_name)  # noqa: SLF001
        if latest is None:
            raise HTTPException(status_code=404, detail="no public-log entry published yet")
        return _public_log_receipt_json(latest)

    @router.get("/public-log/entries")
    def public_log_entries(since: int = 0) -> list[dict]:
        """Every external-public-log receipt with ``sth_tree_size > since``,
        oldest first -- for monitors and the Trust page. Empty list (never
        404) both when the rail is disabled and when there is simply nothing
        newer than ``since``: this is a read surface over a possibly-empty
        set, not a lookup with a required key.
        """
        publisher = get_public_log_publisher()
        if publisher is None:
            return []
        rows = get_service()._store.get_public_log_receipts_since(  # noqa: SLF001
            publisher.backend_name, since
        )
        return [_public_log_receipt_json(r) for r in rows]

    # --- SCITT Transparency Service (TS) ------------------------------------
    # Mounted at the top level (``/transparency``), distinct from the ``/anchor``
    # operator surface, but backed by the SAME CT log + authority key. The parent
    # router below carries no prefix so this lands at ``/transparency/...``.
    ts = APIRouter(prefix="/transparency", tags=["transparency-service"])

    @ts.post("/register-statement", response_model=RegisterStatementResponse)
    def register_statement(
        req: RegisterStatementRequest, request: Request
    ) -> RegisterStatementResponse:
        """SCITT registration API: register a Signed Statement, issue a COSE Receipt.

        Accepts a SCITT Signed Statement (a COSE_Sign1 CBOR blob) as base64 in
        ``signed_statement_b64``. The Transparency Service computes the CT-log
        entry hash (see ``RegisterStatementResponse.entry_hash_scheme``), appends
        it to the RFC9162 (RFC6962) CT log, and returns a COSE Receipt
        (COSE_Sign1, CBOR tag 18) carrying an RFC6962 inclusion proof to the
        current signed CT root.

        Idempotent: submitting the same signing act twice (including a
        signature-malleated twin) returns the original receipt.

        Under ``CAPSULE_ANCHOR_REGISTER_CHECKS=refuse`` a new CLL checkpoint that
        ``POST /entries`` would refuse, or a bare Producer Envelope, is refused (400,
        401 for a signature, 403 for another key than the log id is held for, 409 for a
        fork or rewrite of a held log, naming no size or root).

        400 for a statement not yet registered whose CWT ``sub``, or whose
        ``mmr-checkpoint`` payload ``log_id``, is over 1024 bytes of UTF-8 or contains
        U+0000 (NUL), and for an ``mmr-checkpoint`` ``key_id`` or ``timestamp`` that does.

        A statement whose payload self-declares ``artifact_type: mmr-checkpoint``
        additionally goes through the checkpoint witness surface: 400 if the
        checkpoint payload is malformed, 409 if this witness already holds a
        checkpoint for its ``log_id`` (only a log's first checkpoint is taken
        here; never co-signed, and the refusal names no size or root).
        """
        if not _POST_LIMITER.is_allowed():
            raise HTTPException(
                status_code=429, detail="rate limit exceeded — try again later", headers=_RATE_LIMITED
            )
        try:
            statement_bytes = base64.b64decode(req.signed_statement_b64, validate=True)
        except (ValueError, base64.binascii.Error) as exc:
            raise HTTPException(
                status_code=400, detail=f"signed_statement_b64 is not valid base64: {exc}"
            ) from exc
        if not statement_bytes:
            raise HTTPException(status_code=400, detail="empty signed statement")
        if len(statement_bytes) > MAX_STATEMENT_BYTES:
            raise HTTPException(
                status_code=413,
                detail=f"statement too large ({len(statement_bytes)} bytes; max {MAX_STATEMENT_BYTES})",
            )

        svc = get_service()
        receipt_alg = requested_receipt_alg(request)
        screen = screen_statement(
            statement_bytes,
            allowlist=get_submitters(),
            key_headers=request.headers.getlist(KEY_HEADER),
        )
        try:
            result = svc.register_signed_statement_full(
                statement_bytes, receipt_alg=receipt_alg, screen=screen
            )
        except CheckpointSignatureError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        except LogKeyMismatchError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except (CheckpointPayloadError, NotACheckpointError, SubjectRefusedError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except (ReceiptAlgError, ReceiptKeyUnavailableError, ReceiptReissueError) as exc:
            raise receipt_alg_http_error(exc) from exc
        except RollbackError as exc:
            # A later mmr-checkpoint for a log_id this witness already holds:
            # the message names no size or root (capsule-anchor#110).
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        if result.would_refuse is not None:
            svc.count_register_refusal(*result.would_refuse)
        return RegisterStatementResponse(
            receipt_b64=base64.b64encode(result.receipt).decode("ascii"),
            entry_hash=result.entry_hash,
            entry_hash_scheme=result.entry_hash_scheme,
            leaf_index=result.leaf_index,
            tree_size=result.tree_size,
            checkpoint_witness=(
                CheckpointWitnessInfo(**result.checkpoint_witness)
                if result.checkpoint_witness is not None
                else None
            ),
            subject=result.subject,
        )

    @ts.get("/statements", response_model=WitnessSubjectResponse)
    def statements_by_subject(subject: str) -> WitnessSubjectResponse:
        """Discovery mechanism 2: resolve every statement registered under
        ``subject`` -- e.g. a judged/cited mesh node's key -- to its receipt
        and claimed payload digest.

        A pure read; never registers anything and never verifies anything.
        Returns **200** with an empty ``entries`` list for a subject nothing
        was ever registered under (a legitimate, non-error answer -- this
        witness holds an open index, not a lookup table with required keys).
        """
        if "\x00" in subject:
            raise HTTPException(status_code=400, detail="subject must not contain U+0000 (NUL)")
        svc = get_service()
        rows = svc.get_statements_by_subject(subject)
        return WitnessSubjectResponse(
            subject=subject,
            entries=[
                WitnessSubjectEntry(
                    entry_hash=row["entry_hash"],
                    capsule_id_digest=row["capsule_id_digest"],
                    payload_form=row["payload_form"],
                    receipt_b64=base64.b64encode(row["receipt"]).decode("ascii"),
                    leaf_index=row["leaf_index"],
                    tree_size=row["tree_size"],
                )
                for row in rows
            ],
        )

    # --- Digest registration (/register, canonical; /v1/digest, legacy alias) --
    # The explicit-opt-in surface: POST {"capsule_id": "<64-hex>"}. Derives
    # statement_bytes = bytes.fromhex(capsule_id) — deterministic, so the offline
    # verifier can recompute the CT leaf from the capsule_id alone — then
    # registers through the identical SCITT CT-log path. Same receipt shape.
    # Both routes share this one handler so /register and /v1/digest can never
    # drift apart.
    def _register_digest(req: DigestRequest, request: Request) -> RegisterStatementResponse:
        if not _POST_LIMITER.is_allowed():
            raise HTTPException(
                status_code=429, detail="rate limit exceeded — try again later", headers=_RATE_LIMITED
            )
        cid = req.capsule_id.lower().strip()
        if len(cid) != 64 or not all(c in "0123456789abcdef" for c in cid):
            raise HTTPException(
                status_code=400,
                detail="capsule_id must be a 64-character hex string (32-byte SHA-256 digest)",
            )
        statement_bytes = bytes.fromhex(cid)
        svc = get_service()
        receipt_alg = requested_receipt_alg(request)
        try:
            result = svc.register_signed_statement_full(statement_bytes, receipt_alg=receipt_alg)
        except SubjectRefusedError as exc:
            # 32 bytes can be spelled to read as a statement with a ``sub``.
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except (ReceiptAlgError, ReceiptKeyUnavailableError, ReceiptReissueError) as exc:
            raise receipt_alg_http_error(exc) from exc
        return RegisterStatementResponse(
            receipt_b64=base64.b64encode(result.receipt).decode("ascii"),
            entry_hash=result.entry_hash,
            entry_hash_scheme=result.entry_hash_scheme,
            leaf_index=result.leaf_index,
            tree_size=result.tree_size,
        )

    v1 = APIRouter(prefix="/v1", tags=["digest"])

    @v1.post("/digest", response_model=RegisterStatementResponse)
    def digest(req: DigestRequest, request: Request) -> RegisterStatementResponse:
        """Legacy alias of ``POST /register`` — register a capsule digest and
        receive an RFC9162 COSE Receipt. Kept for existing callers registered
        against ``anchor.agentactioncapsule.org``; ``/register`` is the
        canonical name on the witness host (see module docstring).

        Accepts a 64-hex SHA-256 capsule_id. The service converts it to 32 raw
        bytes and registers them through the same SCITT CT-log path used by
        ``/transparency/register-statement``, issuing an identical COSE Receipt.

        Idempotent: submitting the same capsule_id twice returns the original receipt.
        Offline verification: ``entry_hash = SHA256(bytes.fromhex(capsule_id))``
        — that is the CT log entry hash the inclusion proof covers.
        """
        return _register_digest(req, request)

    @v1.get("/inclusion/{capsule_id}", response_model=InclusionResolveResponse)
    def inclusion(capsule_id: str) -> InclusionResolveResponse:
        """Read-only resolve: ``capsule_id`` -> CT inclusion proof + COSE Receipt.

        Derives ``entry_hash = SHA256(bytes.fromhex(capsule_id))`` and looks it
        up in the log. Returns **200** with the inclusion evidence if the
        capsule's statement is registered, **404** if it is absent (the
        negative-case DENY), **400** on a malformed capsule_id. This is a pure
        read — it NEVER registers the capsule_id (contrast ``POST /v1/digest``).
        """
        cid = capsule_id.lower().strip()
        if len(cid) != 64 or not all(c in "0123456789abcdef" for c in cid):
            raise HTTPException(
                status_code=400,
                detail="capsule_id must be a 64-character hex string (32-byte SHA-256 digest)",
            )
        entry_hash = hashlib.sha256(bytes.fromhex(cid)).hexdigest()
        svc = get_service()
        cached = svc.get_registered_statement(entry_hash)
        if cached is None:
            raise HTTPException(
                status_code=404,
                detail="capsule_id not found in transparency log",
            )
        receipt_bytes, leaf_index, tree_size = cached
        proof = svc.inclusion_proof_ct(leaf_index, tree_size)
        return InclusionResolveResponse(
            capsule_id=cid,
            entry_hash=entry_hash,
            leaf_index=leaf_index,
            tree_size=tree_size,
            leaf_hash=proof.leaf_hash,
            audit_path=proof.audit_path,
            root_hash=proof.root_hash,
            receipt_b64=base64.b64encode(receipt_bytes).decode("ascii"),
        )

    # --- Witness-host canonical routes: /checkpoints (default) + /register ----
    # (opt-in) -- both top-level, no prefix, so this is the vocabulary
    # witness.agentactioncapsule.org teaches: /checkpoints is the only route a
    # default capsule-emit client ever calls; /register is the explicit
    # opt-in, plain-SCITT-interop case. See the module docstring.
    canonical = APIRouter(tags=["witness-host"])

    def _witness_checkpoint_cose(
        cose_bytes: bytes, key_headers: list[str]
    ) -> CheckpointStampResponse:
        if not _POST_LIMITER.is_allowed():
            raise HTTPException(
                status_code=429, detail="rate limit exceeded — try again later", headers=_RATE_LIMITED
            )
        # CLL -04: a byte-for-byte resubmission of a registered checkpoint
        # statement is recognized before any check of the checkpoint, so a
        # rotated key or a changed allowlist never turns it into a refusal.
        try:
            earlier = get_service().checkpoint_resubmission(cose_bytes)
        except DuplicateCheckpointError as exc:
            raise HTTPException(
                status_code=409, detail={"error": str(exc), "code": exc.code}
            ) from exc
        except (ReceiptAlgError, ReceiptKeyUnavailableError, ReceiptReissueError) as exc:
            raise receipt_alg_http_error(exc) from exc
        if earlier is not None:
            return _stamp_response(earlier, cose_bytes)
        try:
            try:
                submitted_key = decode_key_header(key_headers)
            except ValueError as exc:
                raise NotACheckpointError(str(exc)) from exc
            cp = parse_and_verify_checkpoint_cose(
                cose_bytes, allowlist=get_submitters(), submitted_key=submitted_key
            )
        except NotACheckpointError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except CheckpointSignatureError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        return _witness_checkpoint_cp(cp, cose_bytes)

    def _witness_checkpoint_json(json_bytes: bytes) -> CheckpointStampResponse:
        if not _POST_LIMITER.is_allowed():
            raise HTTPException(
                status_code=429, detail="rate limit exceeded — try again later", headers=_RATE_LIMITED
            )
        try:
            cp = parse_and_verify_checkpoint_json(json_bytes, allowlist=get_submitters())
        except NotACheckpointError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except CheckpointSignatureError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        return _witness_checkpoint_cp(cp, None)

    def _witness_checkpoint_cp(cp: dict, cose_bytes: bytes | None) -> CheckpointStampResponse:
        # Per-submitter-identity budget, IN ADDITION to the global limiter

        # above -- only meaningful for an ENROLLED log_id (grade is not None):
        # a non-enrolled log_id has no pinned identity to rate-limit
        # separately and stays on the shared global budget only.
        if cp.get("grade") is not None:
            entry = get_submitters().get(cp.get("issuer", cp["log_id"]))
            if entry is not None and not _submitter_rate_limit_ok(
                entry.log_id, entry.rate_limit_per_min
            ):
                raise HTTPException(
                    status_code=429,
                    detail=f"rate limit exceeded for submitter {entry.log_id!r} — try again later",
                    headers=_RATE_LIMITED,
                )
        svc = get_service()
        try:
            result = svc.witness_checkpoint(cp)
        except NotACheckpointError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except CheckpointSignatureError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        except LogKeyMismatchError as exc:
            # capsule-anchor#110: another key's checkpoint under a bound
            # log_id. Refused before any continuity check, and the body names
            # nothing about the log (no size, root or time).
            raise HTTPException(status_code=403, detail={"error": str(exc), "code": exc.code}) from exc
        except ContinuityMismatchError as exc:
            # Refuse-on-mismatch (stage 2):
            # never co-signed, never appended. The body carries THIS witness's
            # own last-accepted (mmr_size, root) so an honest client that
            # skipped a cadence can re-prove from the witness's view rather
            # than retrying its own stale prev.
            # A ConsistencyProofRequiredError (policy=enforce, a native log's
            # proof-less later checkpoint) carries a stable ``code`` so a
            # client can tell it apart from a fork/rewrite refusal.
            detail = {
                "error": str(exc),
                "last_accepted_mmr_size": exc.last_accepted_mmr_size,
                "last_accepted_root": exc.last_accepted_root,
            }
            if isinstance(exc, ConsistencyProofRequiredError):
                detail["code"] = exc.code
            raise HTTPException(status_code=409, detail=detail) from exc
        except DuplicateCheckpointError as exc:
            raise HTTPException(
                status_code=409, detail={"error": str(exc), "code": exc.code}
            ) from exc
        except (ReceiptAlgError, ReceiptKeyUnavailableError, ReceiptReissueError) as exc:
            raise receipt_alg_http_error(exc) from exc
        return _stamp_response(result, cose_bytes)

    def _stamp_response(result, cose_bytes: bytes | None) -> CheckpointStampResponse:
        svc = get_service()
        receipt_bytes = result.receipt
        public_log_entry = None
        publisher = get_public_log_publisher()
        if publisher is not None:
            covering = svc._store.get_public_log_receipt_covering(  # noqa: SLF001
                publisher.backend_name, result.tree_size
            )
            if covering is not None:
                public_log_entry = {
                    "backend": covering["backend"],
                    "uuid": covering["uuid"],
                    "log_index": covering["log_index"],
                    "sth_tree_size": covering["sth_tree_size"],
                }
                receipt_bytes = augment_receipt_with_public_log(receipt_bytes, public_log_entry)
        return CheckpointStampResponse(
            receipt_b64=base64.b64encode(receipt_bytes).decode("ascii"),
            entry_hash=result.entry_hash,
            entry_hash_scheme=result.entry_hash_scheme,
            leaf_index=result.leaf_index,
            tree_size=result.tree_size,
            grade=result.receipt_grade,
            continuity_grade=result.continuity_grade,
            continuity_reason=svc.continuity_reason(result, cose_bytes),
            public_log=public_log_entry,
        )

    @canonical.post("/checkpoints", response_model=CheckpointStampResponse)
    async def checkpoints(request: Request) -> CheckpointStampResponse:
        """DEFAULT witness-host route: register a CLL checkpoint, receive a stamp.

        Accepts a CLL (Checkpointed Local Log,
        draft-mih-scitt-checkpointed-local-log) checkpoint as a COSE_Sign1
        statement (single-host witness
        ruling 2026-08-27 -- supersedes the earlier plain-JSON
        ``CheckpointRecord`` body): a CBOR claims map (``kind: cll-checkpoint,
        log_size, commitment, prev_size, prev_commitment, issued_at, ...``)
        wrapped in a COSE_Sign1 envelope whose protected header carries a CWT
        issuer/subject, and, in the -01 to -03 forms, content type
        ``application/cll-checkpoint+cbor`` (draft -04 sets none; any other
        content type is refused). The subject names the log and is constant:
        ``iss`` or the pre-02 ``iss#<log_size>`` (the issuer's own log), or any
        other value, ``iss/logs/<N>`` included, naming a log of its own.
        The raw request body IS the COSE bytes -- no base64, no JSON
        envelope. This is a checkpoint-only surface -- any other artifact
        (including a well-formed COSE_Sign1 for a different content type) is
        refused with **400** ("not a checkpoint") before any signature check
        or log write; content-type sniffing on the UNAUTHENTICATED protected
        header is what funnels every non-checkpoint shape through this ONE
        named rejection path. This is the property that makes the default
        emit path egress checkpoint-only WITHOUT a host-level gate: any
        other artifact simply cannot be registered here, whether or not the
        caller intended to.

        The COSE_Sign1 signature is independently verified server-side
        (``scitt_cose``; capsule-anchor never imports capsule-emit for this):
        Ed25519 (-8, -19) against the public key the envelope's own ``kid``
        is, ML-DSA-65/-87 (-49, -50) against the key in the
        ``Checkpoint-Key`` request header (unpadded base64url), whose
        thumbprint must equal ``kid``. A checkpoint whose key or signature
        doesn't verify is refused with **401** and is never counter-signed.

        **Enrolled submitters** (``submitters.py``, config-driven, NOT open
        enrollment): when the envelope's CWT ``iss`` names an enrolled
        ``log_id``, verification instead uses that submitter's PINNED key --
        under ``-8`` the self-asserted ``kid`` is ignored for that ``iss`` (under
        ``-19``, ``-49`` and ``-50`` it must name the pinned key) -- so
        a stranger cannot mint a stamp claiming an enrolled identity by
        self-signing with their own key. Every other ``log_id`` keeps the
        open self-asserted-``kid`` behavior above, unchanged. An enrolled
        submitter's stamp additionally carries a ``grade``
        (``"mmr-verified"``, or ``"observed-only"`` for a foreign
        accumulator this witness only observes and does not independently
        verify; a receipt issued before the rename carries
        ``"countersigned-observed"``, the same meaning) and is subject to its own configured per-identity rate limit
        on top of the global one.

        **JSON-form enrolled submitters:** an enrolled entry may instead
        declare ``wire_form: json-ed25519`` (``submitters.py``) -- a
        submitter whose own pipeline mints the CLL ``CheckpointRecord`` as
        deterministic JSON + a bare Ed25519 signature, never the COSE_Sign1
        envelope. Sending ``Content-Type: application/cll-checkpoint+json``
        routes here instead of the COSE path (``checkpoint_json.py``); the
        signature is verified against that submitter's PINNED key exactly
        as above, and the same ``grade`` + rate-limit rules apply. JSON form
        is accepted ONLY for a ``log_id`` enrolled with wire_form ==
        json-ed25519 -- every other ``log_id`` (enrolled cose-form or
        unenrolled) sending JSON is refused with a named 400, never silently
        treated as an open self-asserted-key submission (that JSON surface
        was retired -- see ``checkpoint_json.py`` module docstring). Omitting
        the header, or sending the COSE content type, is unchanged from
        today and always routes to the COSE path above.

        CHECKPOINT-AWARE (stage 2):
        inclusion is verified under the accepted witness key; the receipt
        signs the log root, not a clock, and the protected header also signs
        `iat` + `grade`. This
        witness additionally remembers, per `log_id`, the last checkpoint it
        accepted. A checkpoint that omits the optional `consistency_proof`
        claim is **registered only** (graded `"registered"`) under the
        consistency-proof policy `off` or `warn` (`warn` also
        logs and counts it per `log_id`). Under `enforce`, the default
        (`CAPSULE_ANCHOR_REQUIRE_CONSISTENCY_PROOF=enforce`), a NATIVE CLL
        log's proof-less checkpoint for a `log_id` this witness has already
        accepted is refused with **409**, body `code:
        "consistency_proof_required"`; a node that lost its local log state
        must start a new `log_id`. Foreign accumulators and the JSON wire
        form are never refused for the proof's absence. A checkpoint that CARRIES a
        `consistency_proof` is checked against this witness's own
        last-accepted state for `log_id` on TWO axes, refused with **409** on
        either failing (never counter-signed, no log append): (a) the
        submitted `prev_size`/`prev_root` must equal what this witness itself
        last accepted (fork detection), and (b) the proof must independently
        verify (via the neutral CLL core's pure `verify_consistency` -- this
        witness never builds trees) as extending that same last-accepted
        state to the new one (closes the gap field-equality alone leaves: a
        rewritten/truncated tree can carry honest-looking `prev_*` fields).
        The 409 body carries this witness's own last-accepted
        `(mmr_size, root)` so an honest client that skipped a cadence can
        re-prove from the witness's view. A checkpoint from a `log_id` this
        witness has never seen is graded `"first-seen"` -- nothing to be
        consistent with yet, no continuity implied, regardless of whether a
        (moot) proof was attached. See
        ``AnchorerService._check_checkpoint_continuity``'s docstring for the
        full design, and ``CheckpointStampResponse.continuity_grade`` for
        what's returned. **Honesty:** a receipt's continuity claim describes
        only what THIS witness has independently checked against its own
        view -- it is operated by the party that publishes the specification;
        independence is yours to assess. Multi-witness deployment remains the
        anti-equivocation lever a single witness's own claim cannot provide.

        **A log id belongs to its key** (capsule-anchor#110): once this
        witness holds a checkpoint for an UNENROLLED ``log_id``, a checkpoint
        for it signed by any other key is refused with **403**
        (``code: log_key_mismatch``) before any continuity check, so the body
        names no size, root or time. See ``LogKeyMismatchError``.

        Idempotent: resubmitting the same checkpoint (identical `log_id`,
        `mmr_size`, and root) returns the original stamp -- including its
        original protected header -- without creating a new log entry or
        recomputing anything. This holds even across a witness redeploy that
        changes what a NEW checkpoint's receipt carries (e.g. adding `grade`
        or any other field): idempotency is keyed on the checkpoint's own
        content-addressed `entry_hash`, never on when it was submitted or
        what code was live at the time, so a checkpoint already witnessed
        before an upgrade is never re-stamped in the new format by
        resubmission. Only a checkpoint this witness has never seen before
        (a new `mmr_size`/root for that `log_id`) gets a receipt reflecting
        the currently-deployed format.
        """
        if RECEIPT_ALG_HEADER in request.headers:
            # A CNSA 2.0 checkpoint's Receipt is always ML-DSA-87 and any other checkpoint's
            # is Ed25519: nothing here is chosen per request (capsule-anchor#201).
            raise HTTPException(
                status_code=400,
                detail=f"{RECEIPT_ALG_HEADER} is not taken on /checkpoints; a CNSA 2.0 "
                "checkpoint's Receipt is always ML-DSA-87",
            )
        body = await request.body()
        if not body:
            raise HTTPException(status_code=400, detail="empty checkpoint submission")
        if len(body) > MAX_STATEMENT_BYTES:
            raise HTTPException(
                status_code=413,
                detail=f"checkpoint too large ({len(body)} bytes; max {MAX_STATEMENT_BYTES})",
            )
        content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        # Registration blocks (the signature check, the log's writer lock,
        # Postgres): in the thread pool, so the event loop keeps answering
        # other requests meanwhile (capsule-anchor#132).
        if content_type == CLL_CHECKPOINT_JSON_CONTENT_TYPE:
            if KEY_HEADER in request.headers:
                raise HTTPException(
                    status_code=400, detail=f"{KEY_HEADER} is only for an ML-DSA statement"
                )
            return await run_in_threadpool(_witness_checkpoint_json, body)
        return await run_in_threadpool(
            _witness_checkpoint_cose, body, request.headers.getlist(KEY_HEADER)
        )

    @canonical.get(
        "/checkpoints/{log_id:path}",
        response_model=CheckpointReadBackResponse | CheckpointUnprovenOnlyResponse | CheckpointEquivocationsResponse,
    )
    def checkpoint_readback(log_id: str, request: Request, response: Response, sub: str | None = None):
        """Read-only resolve: the last PROVEN checkpoint of ``log_id``,
        split by ruling u226 (capsule-anchor#110).

        ``log_id`` is taken verbatim from the path (``:path`` so an ``iss``
        containing ``/``, e.g. ``trace-registry/v1``, round-trips). With
        ``?sub=``, the path is the log's CWT ``iss`` and the log read is
        (``iss``, ``sub``); its ``log_id``, in the answer and in the signed read,
        is ``log_key(iss, sub)``.

        * **Unsigned read** (neither read header): **200** with only
          ``log_id`` and ``equivocations`` -- any (log_id, mmr_size) position
          where two DIFFERENT roots were witnessed, so anyone can still watch
          a log for forks. No size, root, time or receipt: those would show
          the log's cadence to anyone who learned its id.
        * **Signed read** (``checkpoint_read.py``: ``Checkpoint-Read-Time`` +
          ``Checkpoint-Read-Signature``, verified under the log's own key --
          the pinned key of an enrolled submitter, else the key the log is
          bound to): **200** with the stored checkpoint claims, receipt
          evidence and countersign ``grade`` as well.
        * Read headers present but not a valid read by that key: **403**,
          ``{"error", "code"}`` with ``code`` one of
          ``read_signature_malformed``, ``read_time_skew``,
          ``read_key_mismatch``; nothing about the log.
        * Never witnessed by ``POST /checkpoints``: **404**.

        Every answer is ``Cache-Control: no-store``: the full and the
        public answer share one URL, and a shared cache must never hand a
        signed answer to an unsigned reader. A pure read; it never
        registers or mutates anything.
        """
        response.headers["Cache-Control"] = "no-store"
        for name, value in (("log_id", log_id), ("sub", sub)):
            if value is not None and "\x00" in value:
                raise HTTPException(
                    status_code=400,
                    detail=f"{name} must not contain U+0000 (NUL)",
                    headers={"Cache-Control": "no-store"},
                )
        if sub is not None:
            log_id = log_key(log_id, sub)
        svc = get_service()
        # An enrolled issuer's sub-log is enrolled under the issuer.
        issuer = get_submitters().get(log_id) or get_submitters().get(issuer_of(log_id))
        record = svc.get_checkpoint_readback(
            log_id, cose_enrolled=issuer is not None and issuer.wire_form == WIRE_FORM_COSE_SIGN1
        )
        if record is None:
            raise HTTPException(
                status_code=404,
                detail=f"log_id {log_id!r} has never been witnessed by POST /checkpoints",
                headers={"Cache-Control": "no-store"},
            )
        # Only an exact enrolled log_id reads under its pin. Otherwise a log is
        # read under the key it is bound to, except an enrolled issuer's graded
        # /logs/<N> log (CLL -04): a proof-less checkpoint after a pin rotation
        # leaves the bound tip on the retired key, so its record is read under
        # the key that signed that record. That is the largest record, proven or
        # not.
        entry = get_submitters().get(log_id)
        owner = svc.checkpoint_owner_key(log_id)
        largest = max(
            [*record["unproven"], *([record] if "mmr_size" in record else [])], key=lambda r: r["mmr_size"]
        )
        # Only when the two differ: a record written before key_alg was stored
        # has none, and the tip of the same key has it.
        if (
            is_sub_log_id(log_id)
            and largest["grade"] is not None
            and (owner is None or owner[0] != largest["key_id"])
        ):
            owner = (largest["key_id"], largest["key_alg"])
        key_headers = request.headers.getlist(KEY_HEADER)
        key, key_alg = _read_key(entry, owner, key_headers)
        try:
            signed = verify_read(
                log_id,
                request.headers.getlist(READ_TIME_HEADER),
                request.headers.getlist(READ_SIGNATURE_HEADER),
                key,
                time.time(),
                key_alg,
            )
        except ReadRefused as exc:
            raise HTTPException(
                status_code=403,
                detail={"error": str(exc), "code": exc.code},
                headers={"Cache-Control": "no-store"},
            ) from exc
        equivocations = [
            CheckpointEquivocation(
                mmr_size=e["mmr_size"],
                first=CheckpointEquivocationSighting(**e["first"]),
                conflicting=CheckpointEquivocationSighting(**e["conflicting"]),
            )
            for e in record["equivocations"]
        ]
        if not signed:
            return CheckpointEquivocationsResponse(log_id=log_id, equivocations=equivocations)
        unproven = [
            CheckpointUnproven(**{k: u[k] for k in ("mmr_size", "root", "timestamp", "entry_hash")})
            for u in record["unproven"]
        ]
        if "mmr_size" not in record:
            return CheckpointUnprovenOnlyResponse(log_id=log_id, equivocations=equivocations, unproven=unproven)
        return CheckpointReadBackResponse(
            log_id=log_id,
            mmr_size=record["mmr_size"],
            root=record["root"],
            prev_size=record["prev_size"],
            prev_root=record["prev_root"],
            key_id=record["key_id"],
            timestamp=record["timestamp"],
            grade=record["grade"],
            receipt_b64=base64.b64encode(record["receipt"]).decode("ascii"),
            entry_hash=record["entry_hash"],
            entry_hash_scheme=record["entry_hash_scheme"],
            leaf_index=record["leaf_index"],
            tree_size=record["tree_size"],
            continuity_grade=record.get("continuity_grade"),
            equivocations=equivocations,
            unproven=unproven,
            key_b64url=_stored_key_b64url(svc, record),
        )

    @canonical.get(
        "/checkpoint-keys/{kid}",
        response_class=Response,
        responses={200: {"content": {"application/cbor": {}}}},
    )
    def checkpoint_key(kid: str) -> Response:
        """The ML-DSA public key a registered checkpoint was verified under, by the checkpoint's
        ``kid`` (its COSE Key Thumbprint, 64 hex characters, or 96 for the CNSA 2.0 profile), as an
        AKP COSE Key ``{1: 7, 2: kid, 3: alg, -1: pub}``: the collateral data an Auditor needs
        to redo the signature check (RFC 9943 Section 5.1.1.2; capsule-anchor#197). Public and
        unsigned. It is the key this witness verified that checkpoint under, not a statement that
        it is the log's producer: recompute the thumbprint (it must equal ``kid``), verify the
        checkpoint under it, and decide independently whether to trust that key. 404 for a ``kid``
        with no registered checkpoint, or one registered before keys were kept."""
        kid = kid.lower()
        if len(kid) not in (64, 96) or any(c not in "0123456789abcdef" for c in kid):
            raise HTTPException(status_code=400, detail="kid must be 64 or 96 hex characters")
        try:
            held = get_service().get_checkpoint_key(kid)
        except ValueError as exc:
            raise HTTPException(status_code=500, detail="the stored key is not served") from exc
        if held is None:
            raise HTTPException(status_code=404, detail="no checkpoint was registered under this kid")
        alg, key = held
        import cbor2

        return Response(
            content=cbor2.dumps({1: 7, 2: bytes.fromhex(kid), 3: alg, -1: key}),
            media_type="application/cbor",
            headers={"Cache-Control": "public, max-age=3600"},
        )

    @canonical.post("/register", response_model=RegisterStatementResponse)
    def register(req: DigestRequest, request: Request) -> RegisterStatementResponse:
        """EXPLICIT OPT-IN witness-host route: per-record digest registration,
        full SCITT Receipt back -- the plain-SCITT-interop case.

        Identical behavior to the legacy ``/v1/digest`` route (same handler);
        this is the canonical name on the witness host. A bundle (capsule +
        inclusion proof + stamped checkpoint) is already per-record proof --
        this route exists for verifiers that require a per-record SCITT
        Receipt specifically, not as an upgrade path from a checkpoint stamp.

        NEVER called by any default capsule-emit path -- registering a
        record here is a deliberate, separate act by the caller, pinned by a
        no-egress CI test on the client (mirroring the existing "default
        emit never imports the checkpoint subpackage" test).
        """
        return _register_digest(req, request)

    parent = APIRouter()
    parent.include_router(router)
    parent.include_router(ts)
    parent.include_router(v1)
    parent.include_router(canonical)
    return parent
