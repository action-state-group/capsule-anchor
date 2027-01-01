"""capsule-anchor FastAPI app — neutral public anchor service."""
from __future__ import annotations

import base64
import logging
import os
import threading
import time
from importlib.metadata import version
from pathlib import Path

from cryptography.exceptions import UnsupportedAlgorithm
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse

from capsule_anchor.anchoring.store import StoreUnavailable, WriterBusy

#: Seconds a client waits before retrying a write refused for log contention.
_WRITER_BUSY_RETRY_AFTER_S = 2

_ROOT_HTML = Path(__file__).parent / "static" / "root.html"
logger = logging.getLogger("capsule_anchor")


def _start_sth_refresh_thread(svc: object, interval_s: float) -> threading.Thread:
    """Start a daemon thread that periodically re-signs and persists the STH.

    This ensures the STH timestamp advances even during idle periods when no
    new entries arrive. A monitor can detect a dark log by checking whether
    ``now - sth.timestamp > MMD_threshold``; without periodic refresh, a
    log that stops accepting entries looks indistinguishable from a dead one.

    Safe with N Cloud Run instances each running this loop independently:
    the singleton ``signed_tree_heads`` row is written through an atomic
    compare-and-swap on ``(tree_size, timestamp)`` (see
    ``LogStore.put_sth``), so a slower writer can never move the persisted
    STH backwards in time relative to what a client already observed.
    """
    def _run() -> None:
        while True:
            time.sleep(interval_s)
            try:
                if svc.log_size() > 0:  # type: ignore[attr-defined]
                    svc.refresh_sth()  # type: ignore[attr-defined]
            except Exception:  # noqa: BLE001
                pass

    t = threading.Thread(target=_run, daemon=True, name="sth-refresh")
    t.start()
    return t


def _start_retention_prune_thread(svc: object, interval_s: float) -> threading.Thread:
    """Start a daemon thread that periodically ages out expired receipt-cache
    entries per ``CAPSULE_ANCHOR_ENTRY_RETENTION``.

    Only started when a retention window is actually configured (see
    ``create_app``) -- there is nothing to prune when the knob is unlimited,
    so an idle thread would just be dead weight. Prunes the
    ``submitted_statements`` cache ONLY; the append-only log and the
    indefinitely-retained root history are structurally untouched by this
    call — see ``AnchorerService.prune_expired_statements``.
    """
    def _run() -> None:
        while True:
            time.sleep(interval_s)
            try:
                svc.prune_expired_statements()  # type: ignore[attr-defined]
            except Exception:  # noqa: BLE001
                # A daemon thread's uncaught exception kills the thread
                # silently either way (Python does not propagate it); catching
                # keeps the NEXT sweep alive instead of leaving pruning dead
                # for the rest of the process's life. Losing one sweep is
                # safe -- the default is unlimited retention, so a missed
                # sweep only delays a convenience cache eviction, never data.
                pass

    t = threading.Thread(target=_run, daemon=True, name="entry-retention-prune")
    t.start()
    return t


def create_app() -> FastAPI:
    app = FastAPI(
        title="Capsule Anchor",
        description=(
            "Neutral public SCITT Transparency Service. "
            "POST /checkpoints: register a CLL checkpoint (the default witness path), "
            "receive a stamp. POST /register: explicit opt-in per-record digest "
            "registration, receive a full SCITT Receipt. POST "
            "/transparency/register-statement: submit a SCITT Signed Statement "
            "(COSE_Sign1 bytes, base64), receive an RFC9162 COSE Receipt with an "
            "RFC6962 CT-log inclusion proof. Ed25519 authority key; append-only log."
        ),
        # pyproject.toml is the only place the version is written.
        version=version("capsule-anchor"),
    )

    # capsule-anchor#109: log contention (the cross-instance writer lock not
    # taken in time, or an index taken by a writer without it) answers 429
    # with Retry-After on every route that appends -- never a 500. See
    # WriterBusy for what a refused request may have written.
    @app.exception_handler(WriterBusy)
    async def _writer_busy(_request: Request, exc: WriterBusy) -> JSONResponse:
        return JSONResponse(
            status_code=429,
            content={"detail": {"error": f"the log is busy: {exc}; retry", "code": "log_busy"}},
            headers={"Retry-After": str(_WRITER_BUSY_RETRY_AFTER_S)},
        )

    # capsule-anchor#167: the database refused or dropped every connection
    # attempt within the reconnect budget (a Cloud SQL maintenance): 503 with
    # Retry-After on every route, /health included -- never a bare 500. The
    # failure is at a read or at the first connection of a write; a write
    # inside the writer section is never replayed (WriterBusy, 429).
    @app.exception_handler(StoreUnavailable)
    async def _store_unavailable(_request: Request, exc: StoreUnavailable) -> JSONResponse:
        return JSONResponse(
            status_code=503,
            content={"detail": {"error": "the log database is unavailable; retry", "code": "store_unavailable"}},
            headers={"Retry-After": str(_WRITER_BUSY_RETRY_AFTER_S)},
        )

    # A cryptography build without ML-DSA cannot check an ML-DSA checkpoint or
    # read (capsule-anchor#163): say the service cannot, never 500.
    @app.exception_handler(UnsupportedAlgorithm)
    async def _unsupported_algorithm(_request: Request, exc: UnsupportedAlgorithm) -> JSONResponse:
        return JSONResponse(
            status_code=503,
            content={"detail": f"this witness's build does not support the algorithm: {exc}"},
        )

    # Read-only CORS: allow browsers on the standard site to fetch the public
    # log endpoints. GET-only so write paths (all POST) are unaffected.
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["https://agentactioncapsule.org"],
        allow_methods=["GET"],
        allow_headers=[],
        # The transparency log's next-page link (capsule-anchor#133).
        expose_headers=["Link"],
    )

    from capsule_anchor.anchoring.router import (
        configure_service as cfg_anchor,
    )
    from capsule_anchor.anchoring.router import (
        get_router as anchor_router,
    )
    from capsule_anchor.anchoring.service import AnchorerService
    from capsule_anchor.attestation.router import configure_service as cfg_attest
    from capsule_anchor.attestation.service import AttestorService
    from capsule_anchor.signing_key import StaticKeyProvider, load_signing_key

    loaded = load_signing_key()

    # FAIL-CLOSED: an ephemeral signing key invalidates all prior receipts on
    # restart — never acceptable for a real transparency log. Require a stable
    # configured key, or an explicit dev opt-in.
    if loaded.ephemeral and os.environ.get("CAPSULE_ANCHOR_INSECURE_EPHEMERAL_KEY") != "1":
        raise RuntimeError(
            "No signing key configured. Set CAPSULE_ANCHOR_SIGNING_KEY (hex-encoded "
            "Ed25519 seed, e.g. from Secret Manager) or CAPSULE_ANCHOR_SIGNING_KEY_FILE. "
            "An ephemeral key invalidates all previously issued receipts on restart. "
            "For local development only: set CAPSULE_ANCHOR_INSECURE_EPHEMERAL_KEY=1 "
            "to acknowledge this risk and start with a throwaway identity."
        )

    provider = StaticKeyProvider(loaded)
    attestor = AttestorService(key_provider=provider)
    cfg_attest(attestor)  # keep the shared attestor instance coherent

    # FAIL-CLOSED: the DID this instance publishes at /.well-known/did.json
    # must name the host it is actually served from. There is no safe
    # default -- defaulting to our own domain would make every self-hosted
    # instance falsely claim to be the operator of anchor.agentactioncapsule.org.
    # The `Host` header is never used for this
    # either: this service answers
    # identically on every hostname that resolves to it, so the DID must
    # come from static config, not the inbound request.
    public_host = os.environ.get("CAPSULE_ANCHOR_PUBLIC_HOST")
    if not public_host:
        raise RuntimeError(
            "No public host configured. Set CAPSULE_ANCHOR_PUBLIC_HOST to the "
            "hostname this instance is actually served from (e.g. "
            "witness.agentactioncapsule.org for the canonical public instance, "
            "or your own domain when self-hosting). This value becomes the "
            "`did:web:<host>` identity published at /.well-known/did.json."
        )
    operator = os.environ.get("CAPSULE_ANCHOR_OPERATOR") or None

    # Durable storage — FAIL-CLOSED when no DATABASE_URL is set.
    # In-memory storage drops the entire CT log on restart: prior receipts
    # become unverifiable. Require an explicit dev opt-in for volatile mode.
    # Cloud Run (unix socket):
    #   postgresql://USER:PASS@/capsule_anchor?host=/cloudsql/PROJECT:REGION:INSTANCE
    # Standard TCP (local / staging):
    #   postgresql://USER:PASS@HOST:5432/capsule_anchor
    # Requires: pip install 'capsule-anchor[postgres]'
    database_url = os.environ.get("CAPSULE_ANCHOR_DATABASE_URL") or None
    if not database_url and os.environ.get("CAPSULE_ANCHOR_INSECURE_IN_MEMORY") != "1":
        raise RuntimeError(
            "No durable store configured. Set CAPSULE_ANCHOR_DATABASE_URL to a Postgres "
            "connection URL (see deploy/DEPLOY.md and deploy/KEY-MANAGEMENT.md). "
            "In-memory storage silently loses the CT log on restart — prior receipts "
            "become unverifiable without the tree they were issued against. "
            "For local development only: set CAPSULE_ANCHOR_INSECURE_IN_MEMORY=1 "
            "to acknowledge this risk and start with volatile in-memory storage."
        )

    # Consistency-proof policy for NATIVE CLL logs on POST /checkpoints:
    # off | warn | enforce (default enforce). See
    # service.CONSISTENCY_PROOF_POLICIES. A malformed value fails startup
    # closed, like every other knob in this file.
    from capsule_anchor.anchoring.service import (
        CONSISTENCY_PROOF_POLICIES,
        DEFAULT_CONSISTENCY_PROOF_POLICY,
    )

    consistency_proof_policy = (
        os.environ.get("CAPSULE_ANCHOR_REQUIRE_CONSISTENCY_PROOF", DEFAULT_CONSISTENCY_PROOF_POLICY)
        .strip()
        .lower()
    )
    if consistency_proof_policy not in CONSISTENCY_PROOF_POLICIES:
        raise RuntimeError(
            "CAPSULE_ANCHOR_REQUIRE_CONSISTENCY_PROOF must be one of "
            f"{', '.join(CONSISTENCY_PROOF_POLICIES)}; got {consistency_proof_policy!r}"
        )

    from capsule_anchor.anchoring.service import CHECKPOINT_CHECKS_COUNT, CHECKPOINT_CHECKS_SETTINGS

    checkpoint_checks = os.environ.get("CAPSULE_ANCHOR_CHECKPOINT_CHECKS", CHECKPOINT_CHECKS_COUNT).strip().lower()
    if checkpoint_checks not in CHECKPOINT_CHECKS_SETTINGS:
        raise RuntimeError(
            f"CAPSULE_ANCHOR_CHECKPOINT_CHECKS must be one of {', '.join(CHECKPOINT_CHECKS_SETTINGS)}; "
            f"got {checkpoint_checks!r}"
        )

    register_checks = os.environ.get("CAPSULE_ANCHOR_REGISTER_CHECKS", CHECKPOINT_CHECKS_COUNT).strip().lower()
    if register_checks not in CHECKPOINT_CHECKS_SETTINGS:
        raise RuntimeError(
            f"CAPSULE_ANCHOR_REGISTER_CHECKS must be one of {', '.join(CHECKPOINT_CHECKS_SETTINGS)}; "
            f"got {register_checks!r}"
        )

    entries_checks = os.environ.get("CAPSULE_ANCHOR_ENTRIES_CHECKS", CHECKPOINT_CHECKS_COUNT).strip().lower()
    if entries_checks not in CHECKPOINT_CHECKS_SETTINGS:
        raise RuntimeError(
            f"CAPSULE_ANCHOR_ENTRIES_CHECKS must be one of {', '.join(CHECKPOINT_CHECKS_SETTINGS)}; "
            f"got {entries_checks!r}"
        )

    entries_continuity = os.environ.get("CAPSULE_ANCHOR_ENTRIES_CONTINUITY", "off").strip().lower()
    if entries_continuity not in ("off", "on"):
        raise RuntimeError(f"CAPSULE_ANCHOR_ENTRIES_CONTINUITY must be one of off, on; got {entries_continuity!r}")

    # u480: the registration policy for embedded payloads (RFC 9943 5.1.1):
    # by default a statement's embedded payload is stored detached (its
    # SHA-256), unless it is itself a digest. Malformed values fail startup.
    from capsule_anchor.anchoring.payload_policy import policy_from_env
    from capsule_anchor.anchoring.service import MAX_STATEMENT_BYTES

    payload_policy = policy_from_env(statement_limit=MAX_STATEMENT_BYTES)

    # capsule-anchor#201: optional ML-DSA Receipt keys. None configured leaves Receipts
    # Ed25519 only; a malformed seed fails startup.
    from capsule_anchor.signing_key import load_mldsa_receipt_keys

    mldsa_receipt_keys = load_mldsa_receipt_keys()
    for _alg, _key in sorted(mldsa_receipt_keys.items()):
        logger.info("ML-DSA Receipt key loaded: COSE alg %s, kid %s", _alg, _key.kid.hex())

    if database_url:
        from capsule_anchor.anchoring.store import PostgresLogStore
        _store: object = PostgresLogStore(database_url)
        _svc = AnchorerService(
            attestor=attestor,
            store=_store,
            consistency_proof_policy=consistency_proof_policy,
            checkpoint_checks=checkpoint_checks,
            register_checks=register_checks,
            entries_checks=entries_checks,
            entries_continuity=entries_continuity == "on",
            payload_policy=payload_policy,
            receipt_issuer=f"did:web:{public_host}",
            mldsa_receipt_keys=mldsa_receipt_keys,
        )
    else:
        _svc = AnchorerService(
            attestor=attestor,
            consistency_proof_policy=consistency_proof_policy,
            checkpoint_checks=checkpoint_checks,
            register_checks=register_checks,
            entries_checks=entries_checks,
            entries_continuity=entries_continuity == "on",
            payload_policy=payload_policy,
            receipt_issuer=f"did:web:{public_host}",
            mldsa_receipt_keys=mldsa_receipt_keys,
        )
    logger.info("embedded payloads: %s", payload_policy.describe()["embedded_payloads"])
    logger.info("consistency-proof policy for native checkpoint logs: %s", consistency_proof_policy)
    cfg_anchor(_svc)
    # Read the log once now, so the first registration on a new instance does
    # not do it while holding the service lock (capsule-anchor#109), and hash
    # the tree once, so the first root or consistency proof does not either
    # (capsule-anchor#132): a new process's subtree memo starts empty.
    _svc.log_size()
    _svc.ct_root()

    # Enrolled external checkpoint submitters (POST /checkpoints identity
    # pinning) -- loads from CAPSULE_ANCHOR_CHECKPOINT_SUBMITTERS_FILE if
    # set, else the in-package default (packages/capsule_anchor/config/
    # checkpoint_submitters.json, shipped in the image), else empty (no
    # log_id is gated). A PRESENT-but-malformed file fails startup closed --
    # see submitters.SubmitterAllowlist.from_env_or_default.
    from capsule_anchor.anchoring.router import configure_submitters
    from capsule_anchor.anchoring.submitters import SubmitterAllowlist

    configure_submitters(SubmitterAllowlist.from_env_or_default())

    # Background periodic STH refresh — keeps the persisted STH fresh even
    # during idle periods. Interval defaults to 60 s; override via
    # CAPSULE_ANCHOR_STH_REFRESH_INTERVAL (seconds). This is a daemon thread
    # so it never blocks process shutdown.
    _sth_interval = float(os.environ.get("CAPSULE_ANCHOR_STH_REFRESH_INTERVAL", "60"))
    _start_sth_refresh_thread(_svc, _sth_interval)

    # Entry retention — ages out the
    # submitted_statements receipt cache per CAPSULE_ANCHOR_ENTRY_RETENTION.
    # Default unlimited: entry_retention_seconds() raises on a malformed
    # value (fail-closed, like every other knob in this file) and returns
    # None when unset, in which case no thread starts -- upgrade is a no-op.
    from capsule_anchor.anchoring.retention import entry_retention_seconds

    if entry_retention_seconds() is not None:
        _retention_interval = float(
            os.environ.get("CAPSULE_ANCHOR_ENTRY_RETENTION_SWEEP_INTERVAL", "3600")
        )
        _start_retention_prune_thread(_svc, _retention_interval)

    # External public-log rail (Rekor by default).
    # Off by default (CAPSULE_ANCHOR_PUBLIC_LOG=none); additive to everything
    # above -- existing /checkpoints, /register, and /anchor/anchor receipts
    # are byte-for-byte unaffected when disabled, and Rekor is never called
    # inline from any of those request paths when enabled (see
    # public_log/scheduler.py).
    _public_log_backend = os.environ.get("CAPSULE_ANCHOR_PUBLIC_LOG", "none").strip().lower()
    if _public_log_backend not in ("none", "rekor"):
        raise RuntimeError(
            f"Unknown CAPSULE_ANCHOR_PUBLIC_LOG backend {_public_log_backend!r} "
            "(expected 'rekor' or 'none')"
        )
    _public_log_publisher = None
    if _public_log_backend == "rekor":
        # FAIL-CLOSED: an ephemeral key changes identity on every restart --
        # publishing its STHs into a permanent external log is noise a
        # relying party can never pin to a stable authority. This check is
        # independent of CAPSULE_ANCHOR_INSECURE_EPHEMERAL_KEY: that flag
        # only acknowledges the ephemeral-key risk for LOCAL use, it does not
        # make publishing that identity externally meaningful.
        if loaded.ephemeral:
            raise RuntimeError(
                "CAPSULE_ANCHOR_PUBLIC_LOG=rekor requires a stable signing key. "
                "Set CAPSULE_ANCHOR_SIGNING_KEY (or _SIGNING_KEY_FILE) first -- "
                "an ephemeral key's STHs would be published to Rekor under an "
                "identity that changes on every restart."
            )
        from capsule_anchor.public_log import (
            PublicLogPublisher,
            RekorPublicLog,
            start_publisher_thread,
        )

        _rekor_url = os.environ.get("CAPSULE_ANCHOR_REKOR_URL", "https://rekor.sigstore.dev")
        _rekor_timeout = float(os.environ.get("CAPSULE_ANCHOR_PUBLIC_LOG_TIMEOUT", "10"))
        _rekor_interval = float(os.environ.get("CAPSULE_ANCHOR_PUBLIC_LOG_INTERVAL", "300"))
        _rekor_log = RekorPublicLog(
            authority_pubkey=_svc.authority_pubkey(),
            rekor_url=_rekor_url,
            timeout=_rekor_timeout,
            # dsse, not hashedrekord: public Rekor verifies an Ed25519
            # hashedrekord as Ed25519ph over SHA-512 and refuses our plain
            # Ed25519 signature (see public_log/rekor.py).
            sign=_svc.attestor.attest,
        )
        _public_log_publisher = PublicLogPublisher(_svc, _rekor_log, _svc._store)
        logger.info(
            "public log rail enabled: backend=rekor url=%s interval=%ss",
            _rekor_url,
            _rekor_interval,
        )
        start_publisher_thread(_public_log_publisher, _rekor_interval)

    from capsule_anchor.anchoring.router import configure_public_log_publisher

    configure_public_log_publisher(_public_log_publisher)

    @app.on_event("shutdown")
    def _shutdown_public_log() -> None:
        if _public_log_publisher is not None:
            # Best-effort final publish so the last-known STH before shutdown
            # is externally visible; never blocks shutdown on failure.
            _public_log_publisher.publish_if_new()
            _public_log_publisher.close()

    app.include_router(anchor_router())

    # SCRAPI receipt resolution and key discovery (draft-ietf-scitt-scrapi-11 s1.1).
    from capsule_anchor.anchoring.scrapi import get_scrapi_router

    app.include_router(get_scrapi_router())

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def root() -> HTMLResponse:
        return HTMLResponse(_ROOT_HTML.read_text(encoding="utf-8"))

    @app.get("/health", tags=["meta"])
    @app.get("/healthz", tags=["meta"])
    @app.get("/livez", tags=["meta"])
    def health() -> dict:
        from capsule_anchor.anchoring.retention import declared_posture
        from capsule_anchor.anchoring.router import get_service
        svc = get_service()
        tree_size = svc.log_size()
        result: dict = {
            "ok": True,
            # Scheme only ("env" | "file" | "generated") -- never the
            # key-file PATH. `loaded.source` for the file case is
            # `f"file:{key_file}"`; a public /health must never leak where
            # on disk (or which mounted secret) the signing key lives.
            "signing_key_source": loaded.source.split(":", 1)[0],
            "signing_key_ephemeral": loaded.ephemeral,
            "key_id": svc.attestor.key_id,
            "tree_size": tree_size,
            "storage": "postgres" if database_url else "memory",
            # The DECLARED entry-
            # retention posture -- "unlimited" or "<seconds>s". Read this
            # BEFORE depending on the service: root history (consistency +
            # equivocation detection) is retained forever regardless of this
            # value; only the receipt re-issue cache ages out. A policy
            # nobody can read is not a promise.
            "entry_retention": declared_posture(),
            # u480: what an embedded payload is kept as. The full policy and
            # privacy posture: GET /transparency/registration-policy.
            "embedded_payloads": "as_submitted_up_to_cap" if payload_policy.store_embedded else "detached",
        }
        if tree_size > 0:
            try:
                sth = svc.get_sth()
                result["latest_sth_timestamp"] = sth.timestamp.isoformat()
                result["latest_root_hash"] = sth.root_hash
            except StoreUnavailable:
                raise  # the database went away between the two reads: 503, not a healthy answer
            except Exception:  # noqa: BLE001, S110
                pass
        # Public-log rail: surfaced only when the rail is
        # enabled. A degraded rail NEVER flips `ok` to false -- the witness's
        # core function (countersigning + the CT log) is unaffected by an
        # external log being unreachable.
        if _public_log_publisher is not None:
            result["public_log"] = "degraded" if _public_log_publisher.degraded else "ok"
        return result

    @app.get("/transparency/registration-policy", tags=["transparency-service"])
    def registration_policy() -> dict:
        """This service's registration policy and privacy posture, published so
        an issuer can decide what to submit (RFC 9943 5.1.1 and 8.2: the
        privacy check is the issuer's). Reflects this instance's configuration.

        ``receipts`` and ``signed_tree_heads`` say how an outside verifier
        checks a receipt with nothing but this response and the key it names
        (capsule-anchor#124). RFC 9943 Section 5.1.1 leaves the encoding of a
        registration policy to the operator; the vocabulary is RFC 9942's."""
        from capsule_anchor.anchoring.checkpoint_cose import MAX_SUB_BYTES
        from capsule_anchor.anchoring.router import get_service
        from capsule_anchor.anchoring.service import (
            MAX_LOG_KEY_BYTES,
            MAX_STATEMENT_BYTES,
            MAX_STATEMENT_SUB_BYTES,
            consistency_proof_rules,
            receipt_rules,
            sth_rules,
        )
        svc = get_service()
        receipts = receipt_rules()
        receipts["entry"]["countable_entries"] = (
            "a Receipt POST /entries issued while this instance checked continuity there is over SHA-256 of the "
            "statement with its unprotected header emptied, and stays valid if the setting is turned off. Every "
            "other POST /entries Receipt is over SHA-256 of the posted bytes. A verifier computes both and takes "
            "the one the inclusion proof verifies. Either of POST /entries and POST /checkpoints answers a "
            "resubmission with the first registration's Receipt, whose entry follows the route that made it"
        )
        if svc.entries_continuity:
            receipts["entry"]["registered_bytes"]["POST /entries"] = (
                "a checkpoint POST /checkpoints has not taken: the COSE_Sign1 with its unprotected header "
                "emptied, entry = SHA-256 of those bytes; it is held to the continuity check of POST /checkpoints "
                "and its Receipt carries cll-continuity as that route's does. One /checkpoints has taken, and one "
                "registered here before this rule: the posted bytes exactly, with no continuity assertion"
            )
            receipts["entry"]["scheme"] = receipts["entry"]["scheme"].replace(
                "SHA-256 of the posted bytes", "SHA-256 of the bytes registered_bytes names"
            )
            receipts["entry"]["continuity_refusals"] = (
                "a fork or rewrite of a held log, or another key under its id, gets no Receipt on POST /entries, "
                "POST /checkpoints or POST /transparency/register-statement"
            )
        receipts["key"] = {
            "alg": "Ed25519",
            "key_id": svc.attestor.key_id,
            "key_id_derivation": "the first 16 hex characters of SHA-256 over the raw 32-byte public key",
            "public_key": "GET /anchor/log-pubkey (pubkey_hex: the raw 32-byte key, hex; key_id), "
            "GET /.well-known/did.json (verificationMethod publicKeyJwk.x, base64url), or SCRAPI key "
            "discovery: GET /.well-known/scitt-keys (COSE Key Set, the signing key and any retired key "
            "the operator lists) and GET /.well-known/scitt-keys/{kid}",
            "receipt_issuer": svc.receipt_issuer,
            "selection": "select the key by the receipt's kid (or a signed tree head's signature.key_id); "
            "for a receipt without kid, try each published key until one verifies",
            "ml_dsa": [
                {"alg": k.alg, "kid_hex": k.kid.hex(), "public_key_hex": k.public_key.hex()}
                for k in svc.mldsa_receipt_keys()
            ],
            "rotation": "key_id here is the key signing now. A receipt or tree head signed by a retired "
            "key verifies only against that key as its operator publishes it (OPERATOR_GUIDE.md, Key "
            "rotation); with no published key that verifies, the receipt cannot be checked",
        }

        leaves = []
        if _public_log_publisher is not None:
            leaves.append("this service's own signed tree heads, to an external public log")
        if os.environ.get("CAPSULE_ANCHOR_TSA_ENABLED") == "1":
            leaves.append("the SHA-256 of a countersigned root, to an RFC 3161 timestamp authority")
        leaves.extend(extension_disclosures)
        return {
            "statement_max_bytes": MAX_STATEMENT_BYTES,
            "acceptance_limits": {
                "statement_cwt_sub_max_utf8_bytes": MAX_STATEMENT_SUB_BYTES,
                "checkpoint_log_id_max_utf8_bytes": MAX_LOG_KEY_BYTES,
                "checkpoint_constant_sub_max_utf8_bytes": MAX_SUB_BYTES,
                "checkpoint_constant_sub": "a sub other than iss, iss#<log_size> and iss/logs/<N>",
                **(
                    {
                        "checkpoint_on_entries": "refused when it does not fit what the witness holds for its "
                        "log: another key, or neither already held at its size nor passing the continuity check"
                    }
                    if svc.entries_checks == "refuse"
                    else {}
                ),
                **(
                    {
                        "checkpoint_issuer": "an unenrolled iss ending /logs/<N> is refused on /checkpoints and "
                        + (
                            "/entries and /transparency/register-statement"
                            if svc.register_checks == "refuse"
                            else "/entries"
                        )
                        + ": it cannot be told apart from the sub that names one of an issuer's logs"
                    }
                    if svc.checkpoint_checks == "refuse"
                    else {}
                ),
            },
            "signed_statements": {
                "signature_verified_at_registration": False,
                "issuer_binding": "open: any issuer may register; a receipt attests inclusion, not issuer identity",
                **payload_policy.describe(),
                **(
                    {
                        "checked": "a CLL checkpoint is refused if it is malformed, if its signature does not verify, "
                        "or if it does not fit what this witness holds for its log (its key, and the continuity "
                        "check of POST /checkpoints); a bare Producer Envelope (a capsule-id content type without "
                        "CWT iss and sub) is refused"
                    }
                    if svc.register_checks == "refuse"
                    else {}
                ),
            },
            "recommended_submission": "a statement made over a hash (RFC 9943 6.2 hash envelope: "
            "payload = the digest, protected header 258 payload_hash_alg); keep the preimage yourself",
            "consistency_proof": consistency_proof_rules(svc.consistency_proof_policy),
            "receipts": receipts,
            "signed_tree_heads": sth_rules(),
            "privacy": {
                "stored": [
                    "the log's leaf hashes (entry hashes) and the receipts issued for them",
                    "per-log_id checkpoint state and recorded equivocations",
                    "the signed tree heads",
                    "for a statement naming a CWT subject: the subject, the entry hash, and its payload "
                    "as the embedded-payload policy above says (a digest, or a payload's SHA-256)",
                    "for /anchor/anchor: the caller's tenant_id and root hash",
                ],
                "leaves": leaves,
                "telemetry": "none",
            },
        }

    @app.get("/.well-known/did.json", tags=["meta"])
    def did_document() -> dict:
        """DID document for the authority's Ed25519 signing key (did:web).

        Allows verifiers and witnesses to resolve the authority's key identity
        out-of-band. The ``x`` field is the raw 32-byte Ed25519 public key
        encoded as base64url (no padding), per RFC 8037 / JWK OKP.

        ``id``/``verificationMethod[].id`` are derived from
        ``CAPSULE_ANCHOR_PUBLIC_HOST`` (never hard-coded to our own domain) so
        that a foreign host running this same code serves ITS OWN identity,
        not ours.
        """
        from capsule_anchor.anchoring.router import get_service
        svc = get_service()
        pubkey_bytes = svc.authority_pubkey()
        pubkey_b64url = base64.urlsafe_b64encode(pubkey_bytes).rstrip(b"=").decode()
        key_id = svc.attestor.key_id
        did = f"did:web:{public_host}"
        doc = {
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": did,
            "verificationMethod": [
                {
                    "id": f"{did}#{key_id}",
                    "type": "JsonWebKey2020",
                    "controller": did,
                    "publicKeyJwk": {
                        "kty": "OKP",
                        "crv": "Ed25519",
                        "x": pubkey_b64url,
                    },
                }
            ],
            "assertionMethod": [f"{did}#{key_id}"],
        }
        # Self-declared only -- never our own brand as a fallback. Absent
        # unless the operator running this instance sets it explicitly.
        if operator:
            doc["operator"] = operator
        return doc

    # Installed extensions (entry-point group capsule_anchor.extensions), mounted
    # at startup after every core route; none by default. See extensions.py.
    from capsule_anchor.extensions import load_extensions

    extension_disclosures: list[str] = []
    load_extensions(app, attestor, _svc, extension_disclosures)

    return app


def main() -> None:
    """Console-script entry point (``capsule-anchor``)."""
    import uvicorn

    host = os.environ.get("CAPSULE_ANCHOR_HOST", "0.0.0.0")
    port = int(os.environ.get("CAPSULE_ANCHOR_PORT", "8000"))
    uvicorn.run("capsule_anchor.app:create_app", host=host, port=port, factory=True)


if __name__ == "__main__":
    main()
