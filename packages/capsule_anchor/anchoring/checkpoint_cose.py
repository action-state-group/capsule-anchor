# SPDX-License-Identifier: Apache-2.0
"""Independent COSE_Sign1 decode + verify for CLL checkpoints.

Mirrors ``capsule_emit.checkpoint.cose_wire``'s wire shape EXACTLY (same
content type, same claim-key names, same peak-list commitment encoding) -- and additionally reads the CLL draft -04 form
(no content type, concatenated peaks, a bstr consistency proof, a
``<iss>/logs/<N>`` subject) -- but is reimplemented here from scratch on top
of ``scitt_cose`` alone. capsule-anchor never imports capsule-emit: the
witness must verify what a stranger's COSE bytes actually claim and sign,
not trust a co-deployed library's own opinion of them (same boundary rule
``anchoring/service.py``'s hand-rolled COSE Receipt assembly already follows
for the RECEIPT side of this route).

``POST /checkpoints`` (the single-host witness ruling, 2026-08-27) uses
:func:`parse_and_verify_checkpoint_cose` to turn a submitted COSE_Sign1
statement into the same 9-field dict shape the legacy JSON
``CheckpointRecord`` path already produced (``v, kind, log_id, mmr_size,
root, prev_size, prev_root, key_id, timestamp``) -- so
``AnchorerService.witness_checkpoint`` and its CT-log digest/idempotency
scheme (``_checkpoint_digest`` over that exact 9-field signing body) stay
completely unchanged; only how the checkpoint's fields are AUTHENTICATED and
extracted from the wire changes, from a JSON ``signature`` field to an
independently-verified COSE_Sign1 envelope.
"""
from __future__ import annotations

import collections.abc
import io
import re
import unicodedata

import cbor2
from cll.checkpoint.core import ConsistencyProof, InvalidArgumentError
from cll.checkpoint.core import leaf_count as mmr_leaf_count
from cll.checkpoint.core import peaks as mmr_peaks

from .checkpoint_keys import (
    ALG_ED25519,
    DIGEST_LEN,
    HASH_BY_KID_LEN,
    KEY_HEADER,
    ML_DSA_SIZES,
    decode_key_header,
    log_hash_for_key,
    ml_dsa_public_key,
    ml_dsa_thumbprint,
)
from .service import (
    _decode_cose_sign1,
    LOG_KEY_SEP,
    MAX_LOG_KEY_BYTES,
    CheckpointSignatureError,
    NotACheckpointError,
    checkpoint_statement_ids,
    fold_peaks,
    verify_consistency,
)
from .submitters import SubmitterAllowlist, is_observed_only

#: Must match capsule_emit.checkpoint.cose_wire.CLL_CHECKPOINT_CONTENT_TYPE
#: byte-for-byte -- this is the ONE wire shape both sides speak, not a
#: capsule-anchor-invented variant.
CLL_CHECKPOINT_CONTENT_TYPE = "application/cll-checkpoint+cbor"

#: Must match capsule_emit.checkpoint.cose_wire.WIRE_KIND.
WIRE_KIND = "cll-checkpoint"

#: COSE protected-header label for `alg` (RFC 9052 §3.1).
_HDR_ALG = 1
#: COSE protected-header label for `kid` (RFC 9052 §3.1).
_HDR_KID = 4
#: COSE protected-header label for `content_type` (RFC 9052 §3.1).
_HDR_CONTENT_TYPE = 3
#: CWT_Claims header parameter (RFC 9597).
_HDR_CWT_CLAIMS = 15


#: CLL names a log by the pair (iss, sub) and leaves ``sub`` free but constant per
#: log. Three shapes keep the log key they have always had: ``iss`` and the pre-02
#: ``iss#<log_size>`` (key ``iss``), and ``<iss>/logs/<N>`` (key: the whole
#: subject). Any other ``sub`` is keyed as ``iss + LOG_KEY_SEP + sub``.
#: The longest ``sub``, in UTF-8 bytes, that makes a key of its own that way.
MAX_SUB_BYTES = 256
_LOG_SUBJECT_SUFFIX = re.compile(r"/logs/[0-9]+")
#: A key that ends in ``/logs/<N>``: the issuer it may belong to, and the suffix. Greedy, so
#: it is the LAST such suffix of a nested key that is stripped.
_SUB_LOG_KEY = re.compile(r"(.+)/logs/[0-9]+")


_ENDS_LIKE_SUB_LOG = re.compile(r"/logs/[0-9]+\Z")

#: Why an unenrolled issuer ending ``/logs/<N>`` is refused under ``refuse``.
ISSUER_FORM_REFUSAL = (
    "CWT issuer ends /logs/<N>, which cannot be told apart from the sub that names one of an issuer's logs"
)


def is_sub_log_id(log_id: str) -> bool:
    """Whether ``log_id`` is a log named by its subject, apart from its issuer's own
    log: an ``<issuer>/logs/<N>`` key or an ``issuer + LOG_KEY_SEP + sub`` key."""
    return LOG_KEY_SEP in log_id or _SUB_LOG_KEY.fullmatch(log_id) is not None


def issuer_of(log_id: str) -> str:
    """The issuer a log key belongs to: the key itself, unless it names a sub-log."""
    if LOG_KEY_SEP in log_id:
        return log_id.split(LOG_KEY_SEP, 1)[0]
    match = _SUB_LOG_KEY.fullmatch(log_id)
    return log_id if match is None else log_id[: log_id.rindex("/logs/")]


def _is_pre02_subject(issuer: str, subject: str) -> bool:
    """Whether ``subject`` has the pre-02 shape ``<issuer>#<digits>``."""
    return subject.startswith(issuer) and re.fullmatch(r"#[0-9]+", subject[len(issuer) :]) is not None


def _is_logs_subject(issuer: str, subject: str) -> bool:
    return subject.startswith(issuer) and _LOG_SUBJECT_SUFFIX.fullmatch(subject[len(issuer) :]) is not None


def log_key(issuer: str, subject: str) -> str:
    """The key this witness holds the log (``issuer``, ``subject``) under. It does not
    check the pair: :func:`parse_and_verify_checkpoint_cose` does, before it stores
    anything."""
    if subject == issuer or _is_pre02_subject(issuer, subject):
        return issuer
    if _is_logs_subject(issuer, subject):
        return subject
    return f"{issuer}{LOG_KEY_SEP}{subject}"


def _peek_unauthenticated_issuer(protected: dict) -> str | None:
    """Structurally read the CWT ``iss`` claim out of an ALREADY-DECODED
    protected header, without any signature check.

    Only used to decide, BEFORE verification, whether ``log_id`` names an
    enrolled submitter -- and therefore which key gets used to verify (the
    submitter's pinned key, never the envelope's own self-asserted ``kid``).
    Never trusted as an authenticated value: the returned claim is thrown
    away unless the corresponding signature later verifies under the
    resolved key (see ``parse_and_verify_checkpoint_cose``, which re-derives
    ``issuer`` from ``parsed["issuer"]`` -- the AUTHENTICATED field -- after
    verification, and never returns this peeked value directly).
    """
    from scitt_cose.statement import CWT_ISS, HDR_CWT_CLAIMS

    claims = protected.get(HDR_CWT_CLAIMS)
    if not isinstance(claims, dict):
        return None
    iss = claims.get(CWT_ISS)
    if isinstance(iss, (bytes, bytearray)):
        return bytes(iss).decode("utf-8", errors="replace")
    return iss if isinstance(iss, str) else None


def _root_from_peaks(peak_hashes: list[bytes], hash_name: str = "sha256") -> bytes:
    """Right-to-left pairwise fold, no domain-separator byte -- reimplements
    ``capsule_emit.checkpoint.core.root_from_peaks`` exactly (same fold
    order, same empty-MMR-is-zero-bytes convention) so a checkpoint's
    reconstructed ``root``/``prev_root`` match what the producer itself
    computed, without capsule-anchor importing capsule-emit to get there. The
    hash is the log's: SHA-256, or SHA-384 for a CNSA 2.0 log (CLL -05)."""
    return fold_peaks(hash_name, peak_hashes)


def _loads_exact(raw: bytes):
    """``cbor2.loads`` that refuses bytes after the first data item."""
    stream = io.BytesIO(raw)
    value = cbor2.CBORDecoder(stream).decode()
    if stream.read(1):
        raise ValueError("trailing bytes after the CBOR data item")
    return value


def _expected_peaks(size: int) -> int:
    """The number of peaks a log of ``size`` nodes has (0 for the empty log).
    ``NotACheckpointError`` for a size that is not a complete MMR size."""
    try:
        return len(mmr_peaks(size))
    except InvalidArgumentError as exc:
        raise NotACheckpointError(f"size {size} is not a valid MMR size") from exc


def _decode_commitment(
    raw,
    *,
    what: str,
    size: int,
    native: bool,
    may_be_empty: bool = True,
    hash_name: str = "sha256",
) -> tuple[list[bytes], bool]:
    """Decode a ``commitment`` or ``prev_commitment`` claim of a log of ``size``
    nodes into its peak hashes, and say whether it used the CLL -04 encoding.

    -04 concatenates the 32-byte peaks, tallest first, with no prefix; the
    older form is a canonical CBOR array of them. A value whose length is
    exactly 32 times the peaks of ``size`` is read as -04 (48 for a SHA-384 log); anything else is read
    as the CBOR array. For a ``native`` log (not a foreign accumulator) the
    peak count must be the one a log of ``size`` has (-04 checks 3 and 4): the
    service compares folded roots, and a commitment with another number of
    peaks could fold to the root of a state it is not."""
    raw = bytes(raw)
    width = DIGEST_LEN[hash_name]
    # The empty log's -04 commitment is zero length: no peaks to concatenate.
    expected = _expected_peaks(size) if native else None
    if not raw:
        peaks = []
        if not may_be_empty:
            raise NotACheckpointError(f"{what} is empty")
        if expected:
            raise NotACheckpointError(
                f"{what} is empty; a log of size {size} has {expected} peaks"
            )
        return peaks, expected == 0
    if expected is not None and len(raw) == width * expected:
        return [raw[i : i + width] for i in range(0, len(raw), width)], True
    try:
        peaks = cbor2.loads(raw)
        parse_error: Exception | None = None
    except Exception as exc:  # noqa: BLE001 -- funnel every decode failure through one named error
        peaks, parse_error = None, exc
    if not isinstance(peaks, list) or not all(
        isinstance(p, (bytes, bytearray)) and len(p) == width for p in peaks
    ):
        if expected is not None and len(raw) % width == 0:
            # Concatenated node values, but not the number of them this size has.
            raise NotACheckpointError(
                f"{what} has {len(raw) // width} peaks; a log of size {size} has {expected}"
            )
        if parse_error is not None:
            raise NotACheckpointError(f"{what} is not valid CBOR: {parse_error}") from parse_error
        raise NotACheckpointError(f"{what} is not a CBOR array of {width}-byte peak hashes")
    if expected is not None and len(peaks) != expected:
        raise NotACheckpointError(
            f"{what} has {len(peaks)} peaks; a log of size {size} has {expected}"
        )
    return [bytes(p) for p in peaks], False


def _decode_wire_proof(
    raw: bytes,
    *,
    prev_size: int,
    mmr_size: int,
    old_peaks: list[bytes],
    new_peaks: list[bytes],
    hash_name: str = "sha256",
) -> ConsistencyProof:
    """Decode and verify a CLL -04 ``consistency_proof`` (``bstr .cbor
    [tree-size-1, tree-size-2, consistency-paths, right-peaks]``) against the
    checkpoint's own two commitments: check 8 of the draft, which needs no state.

    Returns the equivalent ``ConsistencyProof`` (``old_peaks`` from
    ``prev_commitment``, ``new_peaks`` from ``commitment``). Raises
    ``NotACheckpointError`` for a malformed proof, one that does not span this
    checkpoint's sizes, or one that does not take ``prev_commitment`` to
    ``commitment``."""
    try:
        content = _loads_exact(bytes(raw))
    except Exception as exc:  # noqa: BLE001
        raise NotACheckpointError(f"consistency_proof is not valid CBOR: {exc}") from exc

    def _hashes(value: object) -> bool:
        return isinstance(value, list) and all(
            isinstance(h, (bytes, bytearray)) and len(h) == DIGEST_LEN[hash_name] for h in value
        )

    if (
        not isinstance(content, list)
        or len(content) != 4
        or not all(isinstance(n, int) and not isinstance(n, bool) for n in content[:2])
        or not isinstance(content[2], list)
        or not all(_hashes(path) for path in content[2])
        or not _hashes(content[3])
    ):
        raise NotACheckpointError(
            "consistency_proof is not [tree-size-1, tree-size-2, [* [* hash]], [* hash]]"
        )
    size_a, size_b, paths, right_peaks = content
    if size_a != prev_size or size_b != mmr_size:
        raise NotACheckpointError(
            "consistency_proof does not span this checkpoint's own "
            f"prev_size={prev_size}/log_size={mmr_size} (claims {size_a}, {size_b})"
        )
    proof = ConsistencyProof(
        v=1,
        kind="consistency",
        size_a=size_a,
        size_b=size_b,
        old_peaks=tuple(p.hex() for p in old_peaks),
        witness=tuple(tuple(bytes(h).hex() for h in path) for path in paths),
        new_peaks=tuple(p.hex() for p in new_peaks),
    )
    # The paths carry every old peak into the new peaks that contain it; the
    # right-peaks are the new peaks that contain none of the old ones.
    # ``verify_consistency`` checks the first, the suffix comparison the second.
    last_old = mmr_peaks(prev_size)[-1]
    first_right = next(i for i, pos in enumerate(mmr_peaks(mmr_size)) if pos >= last_old) + 1
    if (
        not verify_consistency(
            _root_from_peaks(old_peaks, hash_name),
            prev_size,
            _root_from_peaks(new_peaks, hash_name),
            mmr_size,
            proof,
            hash_name,
        )
        or [bytes(h) for h in right_peaks] != new_peaks[first_right:]
    ):
        raise NotACheckpointError(
            "consistency_proof does not take prev_commitment to commitment "
            "(check 8 of the checkpoint checks)"
        )
    return proof


def _decode_consistency_proof(raw: object) -> ConsistencyProof:
    """Decode a wire-form ``consistency_proof`` claim (a CBOR map with
    ``size_a, size_b, old_peaks, witness, new_peaks`` -- see
    ``cll.checkpoint.cose_wire``'s field-mapping) into a
    ``cll.checkpoint.core.ConsistencyProof``.

    Reimplemented HERE, independently of
    ``cll.checkpoint.cose_wire._consistency_proof_from_cbor`` (a private
    helper on a module this witness never imports), matching this file's own
    boundary discipline: decode structurally from what a stranger's bytes
    actually contain, never trust a co-deployed library's parse of them.
    Only the pure verification MATH (``cll.checkpoint.core.verify_consistency``)
    is imported -- the witness never builds trees, per the ruling.

    Raises ``NotACheckpointError`` for anything structurally invalid.
    """
    if not isinstance(raw, dict):
        raise NotACheckpointError("consistency_proof claim is not a CBOR map")
    try:
        size_a = raw["size_a"]
        size_b = raw["size_b"]
        old_peaks = raw["old_peaks"]
        witness = raw["witness"]
        new_peaks = raw["new_peaks"]
    except KeyError as exc:
        raise NotACheckpointError(f"consistency_proof claim missing field: {exc}") from exc
    if not isinstance(size_a, int) or isinstance(size_a, bool) or size_a < 0:
        raise NotACheckpointError("consistency_proof.size_a must be a non-negative integer")
    if not isinstance(size_b, int) or isinstance(size_b, bool) or size_b < 0:
        raise NotACheckpointError("consistency_proof.size_b must be a non-negative integer")
    if not isinstance(old_peaks, list) or not all(
        isinstance(p, (bytes, bytearray)) and len(p) == DIGEST_LEN['sha256'] for p in old_peaks
    ):
        raise NotACheckpointError("consistency_proof.old_peaks must be an array of 32-byte hashes")
    if not isinstance(new_peaks, list) or not all(
        isinstance(p, (bytes, bytearray)) and len(p) == DIGEST_LEN['sha256'] for p in new_peaks
    ):
        raise NotACheckpointError("consistency_proof.new_peaks must be an array of 32-byte hashes")
    if not isinstance(witness, list) or not all(
        isinstance(w, list)
        and all(isinstance(h, (bytes, bytearray)) and len(h) == DIGEST_LEN['sha256'] for h in w)
        for w in witness
    ):
        raise NotACheckpointError(
            "consistency_proof.witness must be an array of arrays of 32-byte hashes"
        )
    return ConsistencyProof(
        v=1,
        kind="consistency",
        size_a=size_a,
        size_b=size_b,
        old_peaks=tuple(bytes(p).hex() for p in old_peaks),
        witness=tuple(tuple(bytes(h).hex() for h in w) for w in witness),
        new_peaks=tuple(bytes(p).hex() for p in new_peaks),
    )


def _extract_protected_fields(
    cose_bytes: bytes,
) -> tuple[int | None, bytes | None, str | None, str | None]:
    """Structurally read ``alg``, ``kid``, ``content_type``, and the (unauthenticated)
    CWT ``iss`` claim out of the protected header WITHOUT verifying the
    signature -- needed before verification can even be attempted: the kid
    names a candidate public key, and the peeked ``iss`` decides whether an
    ENROLLED submitter's PINNED key should be used instead (see
    :func:`_peek_unauthenticated_issuer`). ``content_type`` doubles as the
    checkpoint-only gate: any COSE_Sign1 that isn't self-labelled a CLL
    checkpoint is refused here (NotACheckpointError, 400) BEFORE a signature
    check ever runs, so a well-signed statement for a DIFFERENT purpose
    (e.g. a capsule producer envelope) is never mistaken for a bad-signature
    checkpoint (401).

    Uses ``scitt_cose.cose_sign1.strict_decode`` -- the same malleability-
    resistant decoder the verifying path itself uses -- so even this
    unauthenticated peek rejects a malformed/malleable envelope the same way
    the rest of the pipeline would.
    """
    from scitt_cose.cose_sign1 import CoseError, strict_decode

    try:
        outer = strict_decode(cose_bytes)
    except CoseError as exc:
        raise NotACheckpointError(f"malformed COSE_Sign1 message: {exc}") from exc
    value = outer.value
    if not isinstance(value, (list, tuple)) or len(value) != 4:
        raise NotACheckpointError("not a COSE_Sign1 message")
    protected_bstr = value[0]
    protected = cbor2.loads(bytes(protected_bstr)) if protected_bstr else {}
    if not isinstance(protected, dict):
        protected = {}
    kid = protected.get(_HDR_KID)
    kid = bytes(kid) if isinstance(kid, (bytes, bytearray)) else None
    content_type = protected.get(_HDR_CONTENT_TYPE)
    if isinstance(content_type, (bytes, bytearray)):
        content_type = bytes(content_type).decode("utf-8", errors="replace")
    unauth_iss = _peek_unauthenticated_issuer(protected)
    alg = protected.get(_HDR_ALG)
    if not isinstance(alg, int):
        alg = None
    return alg, kid, content_type, unauth_iss


def _ed25519_pubkey_pem(raw: bytes) -> bytes:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    key = Ed25519PublicKey.from_public_bytes(raw)
    return key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)


def _resolve_verify_key(alg, kid: bytes, entry, submitted_key: bytes | None):
    """Pick the key this statement is checked under, in the order CLL -03
    gives (algorithm, key fits it, ``kid`` identifies it). Returns
    ``(public key PEM, stored key_id, key_alg, ml_dsa_public_key)``; ``key_alg`` is the
    ML-DSA code point, or ``None`` for an Ed25519 key, and the last item the raw ML-DSA public
    key actually verified under (the pinned one for an enrolled log), ``None`` for Ed25519."""
    if alg not in ML_DSA_SIZES:
        if submitted_key is not None:
            raise NotACheckpointError(f"{KEY_HEADER} is only for an ML-DSA statement")
        if entry is not None and entry.alg is not None:
            raise CheckpointSignatureError("this log's pinned key is an ML-DSA key")
        raw = entry.pubkey if entry is not None else kid
        # -19 is new here, so it carries -03's kid rule even for an enrolled
        # log; -8 keeps ignoring an enrolled log's kid.
        if alg == ALG_ED25519 and kid != raw:
            raise CheckpointSignatureError("kid is not the key that verifies this checkpoint")
        try:
            return _ed25519_pubkey_pem(raw), raw.hex(), None, None
        except Exception as exc:  # noqa: BLE001 -- 32 arbitrary bytes always parse as SOME Ed25519 key, but stay defensive
            raise NotACheckpointError(f"kid is not a valid Ed25519 public key: {exc}") from exc

    if entry is not None:
        if entry.alg != alg:
            raise CheckpointSignatureError("this log's pinned key does not fit the statement's alg")
        if submitted_key is not None and submitted_key != entry.pubkey:
            raise CheckpointSignatureError(f"{KEY_HEADER} differs from this log's pinned key")
        raw = entry.pubkey
    elif submitted_key is None:
        raise NotACheckpointError(f"an ML-DSA checkpoint needs its public key in {KEY_HEADER}")
    else:
        raw = submitted_key
    try:
        key = ml_dsa_public_key(alg, raw)
    except ValueError as exc:
        raise CheckpointSignatureError(f"the key does not fit the statement's alg: {exc}") from exc
    # CLL -05: SHA-256 thumbprint by default, SHA-384 under the CNSA 2.0 profile (ML-DSA-87
    # with a 48-byte kid); the kid's own width says which, and it must be that key's.
    if kid != ml_dsa_thumbprint(alg, raw, HASH_BY_KID_LEN[len(kid)]):
        raise CheckpointSignatureError("kid is not the thumbprint of the key")
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    pem = key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    return pem, kid.hex(), alg, raw


def _claim_checks(payload: bytes, issued_at: object) -> tuple[str | None, bool]:
    """``(refusal, out_of_order)`` under the library's claim-level rules: why the claims
    map or ``issued_at`` is refused, or ``None``; and whether key order is the only fault
    of the map. What the witness does with either is ``CAPSULE_ANCHOR_CHECKPOINT_CHECKS``."""
    from cll.checkpoint.cose_wire import _CLAIMS_READ, _is_issued_at
    from cll.checkpoint.strictcbor import claim_entries

    out_of_order = False
    try:
        claim_entries(payload, known=_CLAIMS_READ)
    except ValueError as exc:
        try:
            claim_entries(payload, ordered=False, known=_CLAIMS_READ)
        except ValueError as other:
            return f"claims map is not deterministically encoded: {other}", False
        out_of_order = bool(exc)
    if not isinstance(issued_at, str) or not _is_issued_at(issued_at):
        return "issued_at is not an RFC 3339 date-time", out_of_order
    return None, out_of_order


def parse_and_verify_checkpoint_cose(
    cose_bytes: bytes,
    *,
    allowlist: SubmitterAllowlist | None = None,
    submitted_key: bytes | None = None,
) -> dict:
    """Decode + independently verify a COSE-wire CLL checkpoint statement.

    Returns a dict shaped like the legacy JSON ``CheckpointRecord`` path's
    9 signing-body fields (``v, kind, log_id, mmr_size, root, prev_size,
    prev_root, key_id, timestamp``) PLUS a ``grade`` key (``None`` unless
    ``log_id`` is an enrolled submitter -- see below) and a
    ``consistency_proof`` key (a ``cll.checkpoint.core.ConsistencyProof``, or
    ``None`` if the claims carried none), suitable for
    ``AnchorerService.witness_checkpoint`` unchanged (neither ``grade`` nor
    ``consistency_proof`` is one of the signing-body fields
    ``_checkpoint_signing_body`` hashes, so their presence never changes the
    digest/signature math).

    Order of checks (BEFORE any counter-signing, matching the JSON path's
    own two-phase gate):

    1. Structural + self-declared content type (:func:`_extract_protected_fields`)
       -- ``NotACheckpointError`` (-> 400) for anything malformed or not
       self-labelled a CLL checkpoint. This runs BEFORE the signature check
       so a well-formed-but-differently-purposed COSE statement is named
       "not a checkpoint", not misreported as a bad signature.
    2. Signature verification, via ``scitt_cose.statement.parse_signed_statement``.
       An ML-DSA statement (-49/-50) is checked under ``submitted_key``, whose
       thumbprint must equal ``kid`` (``checkpoint_keys.py``), or the pinned
       key. An Ed25519 verification key is normally the public key reconstructed
       from the envelope's own self-asserted ``kid`` (self-contained offline
       verify -- same trust model as
       ``capsule_emit.checkpoint.cose_wire.verify_checkpoint_cose_offline``)
       -- EXCEPT when the envelope's (unauthenticated, merely peeked) CWT
       ``iss`` matches an ENROLLED entry in ``allowlist``: then the
       submitter's PINNED key is used instead, and under ``-8`` ``kid`` is
       ignored. This is what makes an enrolled ``log_id`` a protected
       identity -- a stranger cannot mint a valid stamp for it just by
       self-signing with an arbitrary key and claiming that ``iss``; only a
       signature made by the pinned key verifies.
       ``CheckpointSignatureError`` (-> 401) on failure either way. Never
       counter-signed on failure.
    3. Claims-map decode (kind, log_size, commitment, prev_size,
       prev_commitment, issued_at, CWT subject) -- ``NotACheckpointError``
       (-> 400) for any structurally invalid claim. This step only ever
       reads AUTHENTICATED fields (``parsed["payload"]``/``parsed["issuer"]``/
       ``parsed["subject"]``), i.e. only once step 2 has already passed.

    Decodes (but does NOT itself verify) an attached ``consistency_proof``
    claim -- structural validation only (shape, digest lengths). The actual
    per-``log_id`` continuity check (field-equality against this witness's
    last-accepted checkpoint, AND ``cll.checkpoint.core.verify_consistency``
    against it) is stage-2 state this stateless PARSE function does not have
    -- see ``AnchorerService._check_checkpoint_continuity``, called by
    ``witness_checkpoint``. A checkpoint with ``prev_size == 0`` (a log's
    first-ever checkpoint) carrying a ``consistency_proof`` is accepted here
    structurally; the continuity check itself always grades a truly-unknown
    ``log_id`` ``"first-seen"`` regardless.

    Foreign-accumulator entries (``grade`` ==
    ``submitters.GRADE_OBSERVED_ONLY``) are explicitly NEVER
    checked for internal consistency in v1 regardless -- this witness only
    registers and timestamps the commitment it observed; it does not
    understand or verify a foreign log's own accumulator math.
    """
    alg, kid, content_type, unauth_iss = _extract_protected_fields(cose_bytes)
    # CLL -04 gives a checkpoint no content type; -01 to -03 producers set this
    # one. Any other value marks a statement made for a different purpose.
    if content_type is not None and content_type != CLL_CHECKPOINT_CONTENT_TYPE:
        raise NotACheckpointError(
            f"content_type is {content_type!r}, expected {CLL_CHECKPOINT_CONTENT_TYPE!r} "
            "or none -- not a CLL checkpoint statement"
        )
    # 32 bytes (Ed25519 key or SHA-256 thumbprint), or 48 for the CNSA 2.0 profile's
    # SHA-384 thumbprint (ML-DSA-87 only).
    if kid is None or (
        len(kid) != DIGEST_LEN["sha256"] and log_hash_for_key(alg, len(kid)) != "sha384"
    ):
        raise NotACheckpointError(
            "COSE checkpoint statement carries no 32-byte kid (label 4), or 48-byte kid "
            "with ML-DSA-87 -- cannot verify"
        )
    # CLL -05: the kid's width names the hash of the whole log.
    hash_name = log_hash_for_key(alg, len(kid))

    entry = allowlist.get(unauth_iss) if allowlist is not None and unauth_iss else None
    pubkey_pem, key_id, key_alg, producer_key = _resolve_verify_key(alg, kid, entry, submitted_key)

    from scitt_cose.statement import CWT_ISS, CWT_SUB, parse_signed_statement

    parsed = parse_signed_statement(cose_bytes, public_key_pem=pubkey_pem)
    if not parsed["signature_verified"]:
        raise CheckpointSignatureError(
            "COSE checkpoint signature does not verify under its pinned enrolled key"
            if entry is not None
            else "COSE checkpoint signature does not verify under its own kid"
        )

    # Everything below reads only AUTHENTICATED fields (signature already verified above).
    issuer = parsed["issuer"]
    if not issuer:
        raise NotACheckpointError("statement carries no CWT issuer (log identity)")
    if entry is not None and issuer != entry.log_id:
        # Defensive only: the key was chosen from `entry` based on the
        # UNAUTHENTICATED peek, and the AUTHENTICATED issuer (from the SAME
        # protected header the peek read) must match it exactly, since a
        # single protected header cannot decode to two different `iss`
        # values. A mismatch here means something upstream changed shape.
        raise NotACheckpointError(
            f"authenticated issuer {issuer!r} does not match resolved submitter {entry.log_id!r}"
        )

    try:
        claims = cbor2.loads(parsed["payload"])
    except Exception as exc:  # noqa: BLE001
        raise NotACheckpointError(f"payload is not valid CBOR: {exc}") from exc
    if not hasattr(claims, "get"):
        raise NotACheckpointError("claims payload is not a map")
    if claims.get("kind") != WIRE_KIND:
        raise NotACheckpointError(f"claims 'kind' is {claims.get('kind')!r}, expected {WIRE_KIND!r}")

    mmr_size = claims.get("log_size")
    prev_size = claims.get("prev_size")
    commitment = claims.get("commitment")
    prev_commitment = claims.get("prev_commitment", b"")
    if prev_commitment is None:
        prev_commitment = b""  # as before; a -04 first checkpoint is held to a byte string below
    issued_at = claims.get("issued_at")

    if not isinstance(mmr_size, int) or isinstance(mmr_size, bool) or mmr_size < 0:
        raise NotACheckpointError("log_size must be a non-negative integer")
    if not isinstance(prev_size, int) or isinstance(prev_size, bool) or prev_size < 0:
        raise NotACheckpointError("prev_size must be a non-negative integer")
    if prev_size > mmr_size:
        raise NotACheckpointError(
            f"prev_size ({prev_size}) must not exceed log_size ({mmr_size})"
        )
    if not isinstance(commitment, (bytes, bytearray)):
        raise NotACheckpointError("commitment must be a CBOR byte string")
    if prev_commitment and not isinstance(prev_commitment, (bytes, bytearray)):
        raise NotACheckpointError("prev_commitment must be a CBOR byte string or empty")
    if not isinstance(issued_at, str):
        raise NotACheckpointError("issued_at must be a string (ISO 8601)")
    if "\x00" in issued_at:
        raise NotACheckpointError("issued_at must not contain U+0000 (NUL)")

    # A foreign accumulator is only observed, never checked for internal
    # consistency; every other log is native and its commitments must be the
    # ones a log of its size has.
    native = entry is None or not is_observed_only(entry.grade)
    # The empty log (log_size 0) has one form: both commitments zero-length byte
    # strings and no proof. A foreign accumulator is not a CLL log with one.
    if mmr_size == 0:
        if not native:
            raise NotACheckpointError("log_size must be a positive integer for a foreign accumulator")
        if commitment != b"" or claims.get("prev_commitment") != b"" or "consistency_proof" in claims:
            raise NotACheckpointError(
                "a checkpoint of the empty log (log_size 0) has zero-length commitment and "
                "prev_commitment byte strings and no consistency_proof"
            )
    new_peak_hashes, new_is_04 = _decode_commitment(
        commitment,
        what="commitment",
        size=mmr_size,
        native=native,
        may_be_empty=mmr_size == 0,
        hash_name=hash_name,
    )
    root = _root_from_peaks(new_peak_hashes, hash_name).hex()
    if prev_commitment or (native and prev_size > 0):
        prev_peak_hashes, prev_is_04 = _decode_commitment(
            prev_commitment,
            what="prev_commitment",
            size=prev_size,
            native=native,
            hash_name=hash_name,
        )
        prev_root = _root_from_peaks(prev_peak_hashes, hash_name).hex()
    else:
        prev_peak_hashes, prev_is_04, prev_root = [], False, ""

    raw_proof = claims.get("consistency_proof")
    # The draft -04 wire form: concatenated peaks, a bstr proof. Its checks
    # (6 to 8) are stricter than what the older form is held to: a growth
    # checkpoint must carry its proof, which must verify, and the state it
    # extends is checked for exact equality whatever the proof policy says.
    draft04 = native and (
        new_is_04 or prev_is_04 or isinstance(raw_proof, (bytes, bytearray))
    )
    if hash_name == "sha384" and not draft04:
        # An MMR_SHA384 log is new in CLL -05: it has only the -04 wire form, concatenated
        # peaks and a bstr proof, never the older CBOR peak array.
        raise NotACheckpointError(
            "a CNSA 2.0 checkpoint (MMR_SHA384 log) has its commitments as concatenated "
            "48-byte peaks"
        )
    if draft04 and prev_size == 0 and (
        not isinstance(claims.get("prev_commitment"), (bytes, bytearray)) or claims["prev_commitment"]
    ):
        raise NotACheckpointError(
            "the first checkpoint of a log (prev_size == 0) has a zero-length prev_commitment byte string"
        )
    if draft04 and "leaf_count" in claims:
        if type(claims["leaf_count"]) is not int or claims["leaf_count"] != mmr_leaf_count(mmr_size):
            raise NotACheckpointError(
                f"leaf_count {claims['leaf_count']!r} is not the entry count of a log of size {mmr_size} "
                "(check 5 of the checkpoint checks)"
            )
    if draft04 and not (new_is_04 and (prev_is_04 or prev_size == 0)):
        # The service compares folds, which do not tell an encoding from
        # another; -04 has one, so a checkpoint is in it throughout or not at all.
        raise NotACheckpointError(
            "a checkpoint in the CLL -04 form has both commitments as concatenated peaks"
        )

    # CLL -04: a checkpoint whose log did not grow (prev_size == log_size)
    # commits to the state it extends and nothing else (check 7 of the
    # checkpoint checks): same commitment, no consistency proof.
    if prev_size == mmr_size:
        if bytes(prev_commitment) != bytes(commitment) or "consistency_proof" in claims:
            raise NotACheckpointError(
                "a checkpoint whose log did not grow (prev_size == log_size) must repeat its "
                "prev_commitment as its commitment and carry no consistency_proof"
            )
        if not native:
            # Foreign: only the repeated commitment is checked, as before.
            expected_peaks = _expected_peaks(mmr_size)
            if len(new_peak_hashes) != expected_peaks:
                raise NotACheckpointError(
                    f"commitment has {len(new_peak_hashes)} peaks; a log of size {mmr_size} has {expected_peaks}"
                )

    consistency_proof = None
    if draft04:
        grew = 0 < prev_size < mmr_size
        if "consistency_proof" in claims and raw_proof is None:
            raise NotACheckpointError("consistency_proof must be absent, not null, when there is no proof")
        if raw_proof is None and grew:
            raise NotACheckpointError(
                "a checkpoint whose log grew from a non-empty state must carry a "
                "consistency_proof (check 8 of the checkpoint checks)"
            )
        if raw_proof is not None and not grew:
            raise NotACheckpointError(
                "consistency_proof must be absent when prev_size is 0 or equals log_size "
                "(checks 6 and 7 of the checkpoint checks)"
            )
        if raw_proof is not None:
            if not isinstance(raw_proof, (bytes, bytearray)):
                raise NotACheckpointError("consistency_proof must be a CBOR byte string")
            consistency_proof = _decode_wire_proof(
                raw_proof,
                prev_size=prev_size,
                mmr_size=mmr_size,
                old_peaks=prev_peak_hashes,
                new_peaks=new_peak_hashes,
                hash_name=hash_name,
            )
    elif raw_proof is not None:
        consistency_proof = _decode_consistency_proof(raw_proof)
        if consistency_proof.size_a != prev_size or consistency_proof.size_b != mmr_size:
            raise NotACheckpointError(
                "consistency_proof does not span this checkpoint's own "
                f"prev_size={prev_size}/log_size={mmr_size} "
                f"(claims size_a={consistency_proof.size_a}, size_b={consistency_proof.size_b})"
            )

    # CLL: a log is (`iss`, `sub`) with `sub` constant. `iss`, the pre-02
    # `iss#<log_size>` and `<iss>/logs/<N>` keep their keys, so stored logs carry
    # on; any other `sub` is a log of its own (see ``log_key``). State, dedup and
    # read-back are per key; enrollment and the rate limit stay per issuer.
    subject = parsed["subject"]
    if LOG_KEY_SEP in issuer:
        raise NotACheckpointError("CWT issuer must not contain U+001F")
    if not isinstance(subject, str) or not subject:
        raise NotACheckpointError("statement carries no CWT subject (log identity)")
    # Postgres text holds no NUL; both claims reach the log key.
    if "\x00" in issuer or "\x00" in subject:
        raise NotACheckpointError("CWT issuer and subject must not contain U+0000 (NUL)")
    log_id = issuer
    if subject in (issuer, f"{issuer}#{mmr_size}"):
        # A legacy log key must not be the key of another issuer's /logs/<N> log.
        m = _SUB_LOG_KEY.fullmatch(issuer)
        if allowlist is not None and m is not None and allowlist.get(m.group(1)) is not None:
            raise NotACheckpointError(
                f"issuer {issuer!r} is a /logs/<N> log key of the enrolled submitter {m.group(1)!r}"
            )
    elif _is_pre02_subject(issuer, subject):
        # Such a sub changes with the size; read as a constant one it would split
        # one identity over the issuer's log and a log of its own.
        raise NotACheckpointError(
            f"CWT subject {subject!r} has the pre-02 form of another size than {mmr_size}"
        )
    elif _is_logs_subject(issuer, subject):
        if allowlist is not None and allowlist.get(subject) is not None:
            raise NotACheckpointError(f"subject {subject!r} is the log id of an enrolled submitter")
        log_id = subject
    else:
        if any(unicodedata.category(c) == "Cc" for c in issuer + subject):
            raise NotACheckpointError("CWT issuer and subject must not contain control characters")
        if len(subject.encode("utf-8")) > MAX_SUB_BYTES:
            raise NotACheckpointError(f"CWT subject is longer than {MAX_SUB_BYTES} bytes")
        log_id = log_key(issuer, subject)
    # Every form: the key is `iss`, the `/logs/<N>` sub, or both joined.
    if len(log_id.encode("utf-8")) > MAX_LOG_KEY_BYTES:
        raise NotACheckpointError(
            f"the log_id that CWT iss and subject name is longer than {MAX_LOG_KEY_BYTES} bytes of UTF-8"
        )
    # The forms accepted only since #173 need text iss and sub (-03 check 1);
    # ``scitt_cose`` reads a byte string as text too, so look at the signed claims.
    # CLL -05 asks the same of every CNSA 2.0 checkpoint.
    if (mmr_size == 0 or LOG_KEY_SEP in log_id or hash_name == "sha384") and not all(
        isinstance(parsed["claims"].get(label), str) for label in (CWT_ISS, CWT_SUB)
    ):
        raise NotACheckpointError("CWT iss and subject must be CBOR text strings")

    ids = checkpoint_statement_ids(cose_bytes)
    claim_refusal, claims_out_of_order = _claim_checks(parsed["payload"], issued_at)
    # Registration policy: ``<issuer>/logs/<N>`` is the key of an issuer's sub-log.
    if claim_refusal is None and entry is None and _ENDS_LIKE_SUB_LOG.search(issuer):
        claim_refusal = ISSUER_FORM_REFUSAL
    # -8 has never compared an enrolled log's kid with its pinned key.
    kid_refusal = (
        "kid is not the pinned key of this enrolled log"
        if entry is not None and alg not in ML_DSA_SIZES and kid != entry.pubkey
        else None
    )
    return {
        "v": 1,
        "kind": "mmr_checkpoint",
        "log_id": log_id,
        # The CWT issuer: the enrolled submitter (and its rate limit) when
        # ``log_id`` is a /logs/<N> log of it.
        "issuer": issuer,
        "mmr_size": mmr_size,
        "root": root,
        # The log's hash, which the kid's width names (CLL -05); its width is the root's.
        "hash": hash_name,
        "prev_size": prev_size,
        "prev_root": prev_root,
        # The key that was ACTUALLY checked: an Ed25519 key in hex (the pinned
        # one for an enrolled submitter), or an ML-DSA key's thumbprint kid.
        "key_id": key_id,
        # Not part of the signing body; binds the log to the key's algorithm.
        "key_alg": key_alg,
        # The raw ML-DSA public key the signature verified under (None for Ed25519): kept by
        # the service beside the registration, for Auditors (capsule-anchor#197).
        "producer_key": producer_key,
        "timestamp": issued_at,
        # Not part of _CHECKPOINT_RECORD_FIELDS / the signing body -- purely
        # informational, served on the stamp for an enrolled submitter only.
        "grade": entry.grade if entry is not None else None,
        # Structurally decoded but NOT yet verified -- see this function's
        # docstring. None if the claims carried no consistency_proof.
        "consistency_proof": consistency_proof,
        # True for a native checkpoint in the CLL -04 wire form: the service
        # then holds it to exact continuity even when no proof policy applies.
        "draft04": draft04,
        # CLL -04 Receipt Requirements: the exact bytes of this statement
        # (`statement_id`, a resubmission) and its Sig_structure (`sig_digest`,
        # what `cll-continuity` names). Neither is a signing-body field; the
        # JSON wire form has neither.
        "statement_id": ids[0] if ids else None,
        "sig_digest": ids[1] if ids else None,
        # What the claim-level checks found (see ``_claim_checks``); not signing-body fields.
        "check_refusal": claim_refusal,
        "kid_refusal": kid_refusal,
        "claims_out_of_order": claims_out_of_order,
    }


#: Content types a Producer Envelope carries (Agent Action Capsule).
_CAPSULE_ID_CONTENT_TYPES = (
    "application/agent-action-capsule-id",
    "application/agent-action-capsule-id-sha384",
)


def screen_statement(
    cose_bytes: bytes,
    *,
    allowlist: SubmitterAllowlist | None,
    key_headers: list[str],
) -> tuple[tuple[str, str] | None, dict | None]:
    """What ``/transparency/register-statement`` checks of a statement that is a CLL
    checkpoint or a bare Producer Envelope. ``(refusal, checkpoint)``: ``refusal`` is
    ``(code, detail)`` when the statement is refused as read here, ``checkpoint`` the parsed
    checkpoint when it was read, for the checks that need the service's settings and state.
    Both ``None`` for any other statement, whose signature is not verified.

    ``code`` is ``signature`` (a checkpoint whose signature does not verify), ``checkpoint``
    (one ``POST /entries`` refuses as malformed, for its key or its ``Checkpoint-Key``
    field) or ``producer-envelope``.
    """
    decoded = _decode_cose_sign1(cose_bytes)
    if decoded is None:
        return None, None
    protected_bstr, _unprotected, payload, _signature = decoded
    try:
        protected = cbor2.loads(protected_bstr) if protected_bstr else {}
        content_type = protected.get(_HDR_CONTENT_TYPE)
    except Exception:  # noqa: BLE001 - untrusted input
        return None, None
    try:
        claims = _loads_exact(payload)
        kind = claims.get("kind") if isinstance(claims, collections.abc.Mapping) else None
    except Exception:  # noqa: BLE001 - untrusted input
        kind = None
    # A checkpoint first: one typed as a capsule id is still held to the checkpoint rules.
    if content_type == CLL_CHECKPOINT_CONTENT_TYPE or kind == "cll-checkpoint":
        try:
            return None, parse_and_verify_checkpoint_cose(
                cose_bytes, allowlist=allowlist, submitted_key=decode_key_header(key_headers)
            )
        except CheckpointSignatureError as exc:
            return ("signature", str(exc)), None
        except Exception as exc:  # noqa: BLE001 - every other refusal of the checkpoint reader
            return ("checkpoint", str(exc)), None
    if content_type in _CAPSULE_ID_CONTENT_TYPES:
        cwt = protected.get(_HDR_CWT_CLAIMS)
        if not (isinstance(cwt, collections.abc.Mapping) and cwt.get(1) and cwt.get(2)):
            return ("producer-envelope", "a bare Producer Envelope is not a Signed Statement"), None
    return None, None
