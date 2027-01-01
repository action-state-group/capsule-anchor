"""AnchorerService — countersign tenant roots + a real CT transparency log.

A tenant periodically computes a Merkle root over their (encrypted)
commitment chain and calls ``anchor``; the service:

  1. countersigns ``(tenant_id, root_hash, seq_range, anchored_at)`` with the
     authority key (reused from the attestation subsystem — one signing root),
     producing a ``CountersignedRoot``;
  2. appends a ``TransparencyLogEntry`` to an APPEND-ONLY log. Each entry
     carries ``prev_log_hash`` (chained to its predecessor's tree head) and a
     ``log_signature`` over the new tree head — the original hash-chain that
     existing monitors verify, preserved unchanged;
  3. folds the entry into a **real RFC 6962 (Certificate Transparency) Merkle
     tree** over the log leaves and can emit a **Signed Tree Head (STH)**,
     **inclusion proofs** (a leaf under an STH) and **consistency proofs**
     (between two STHs) — making the anchor auditable by any CT monitor;
  4. returns an ``AnchorReceipt`` with the countersignature, ``log_index`` and
     ``location``.

Two distinct Merkle worlds live in this codebase, deliberately:

  * the TENANT ledger tree — odd-node-promotion semantics
    (``default_crypto.merkle_root``), used for ``inclusion_proof`` over tenant
    leaves so any compatible engine and auditor compute identical roots;
  * the AUTHORITY CT log tree — strict RFC 6962 (``anchoring.ct``), used for
    the STH / log inclusion / consistency proofs an external monitor relies on.

DURABILITY (additive): ``AnchorerService(db_path=None)`` keeps the EXACT prior
in-memory behaviour; passing a path persists the log + countersigned roots to a
stdlib ``sqlite3`` file that rehydrates on reopen.

KEY CUSTODY (additive): pass ``key_provider`` to sign STHs / countersignatures
through the custody seam; if ``None`` we fall back to the in-process attestor
key, staying decoupled from the parallel key-custody subsystem.
"""

from __future__ import annotations

import collections.abc
import contextlib
import hashlib
import json
import logging
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

import cbor2
from cll.cbor import strip_unprotected
from cll.checkpoint.core import height_at
from cll.checkpoint.core import peaks as _mmr_peaks
from cll.checkpoint.core import verify_consistency as _verify_consistency_sha256
from pydantic import BaseModel, computed_field
from scitt_cose.statement import CWT_SUB, HDR_CWT_CLAIMS

from capsule_anchor.attestation.service import AttestorService
from capsule_anchor.contracts.protocols import CryptoCore, KeyProvider
from capsule_anchor.contracts.types import (
    AnchorReceipt,
    CountersignedRoot,
    MerkleProof,
    Signature,
    TransparencyLogEntry,
)

from . import ct
from .payload_policy import EmbeddedPayloadPolicy, stored_payload
from .ct_cache import CachedTree
from .store import (
    _proves_continuity,
    ORIGIN_CHECKPOINT,
    ORIGIN_ENTRY,
    ORIGIN_PLAIN,
    WRITER_LOCK_TIMEOUT_S,
    InMemoryLogStore,
    LogIndexTaken,
    SqliteLogStore,
    StoreUnavailable,
    WriterBusy,
)
from .submitters import is_observed_only
from .tsa import TsaError, timestamp_root_hash, tsa_enabled

logger = logging.getLogger("capsule_anchor")

# Coordinate scheme for the (scaffold) public log location.
_LOG_LOCATION_PREFIX = "as-transparency-log://entry/"
_LOG_KIND_ROOT = "countersigned_root"
# Maximum accepted COSE statement size (bytes). Large enough for any realistic
# Signed Statement; small enough to bound memory/log impact from abuse.
MAX_STATEMENT_BYTES = 64 * 1024  # 64 KB
# SCITT Signed-Statement registration entries (Transparency Service, RFC9162
# CT log). Their CT leaf preimage is ``bytes.fromhex(entry_hash)`` -- the SAME
# 32-byte value returned to the caller as the entry identifier (NOT the
# canonical-JSON entry record used by other kinds) -- see ``ct_leaf_payload``
# / ``compute_entry_hash`` / ``register_signed_statement``.
_LOG_KIND_SCITT = "scitt_statement"


# --- COSE / SCITT receipt wire constants (RFC9052 + draft-cose-merkle-*) -----
#
# This block assembles a COSE_Sign1 (CBOR tag 18) "COSE Receipt" BY HAND with
# cbor2 + the authority's Ed25519 signing primitive. It mirrors the wire format
# of the generic ``scitt-cose`` library (and is what the open verifier's
# ``verify_scitt_receipt`` consumes); once ``scitt-cose`` is published this
# should consolidate onto that library rather than re-encoding here.
#
# Wire shape produced (draft-ietf-cose-merkle-tree-proofs-18):
#   COSE_Sign1 = Tag(18, [protected_bstr, unprotected_map, payload, signature])
#   protected map (then bstr-wrapped) =
#       {1: -19, 395: 1, 15: {6: iat}, [-65537: grade], [-65538: continuity]}
#       1   = alg  -> -19 (Ed25519, RFC 9864; receipts issued before the switch carry -8)
#       395 = vds  ->  1  (RFC9162_SHA256 verifiable-data-structure)
#       15  = CWT claims map (RFC 9597 label 15), always present: {6: iat}
#             where 6 is the RFC 8392 §3.1.6 "iat" claim (an untagged
#             integer, seconds since epoch) -- the WITNESS's own clock at
#             registration, never the submitter's self-asserted timestamp.
#             CLL -04 Receipt Requirements make it mandatory in every
#             checkpoint Receipt, so ``build_cose_receipt`` requires it.
#       -65537 = grade (OPTIONAL, present whenever ``grade`` is given) --
#             private-use protected label (mirrors ``scitt_cose.receipt.HDR_GRADE``)
#             carrying this witness's qualitative grade string
#             (``"observed-only"`` | ``"mmr-verified"``; receipts issued
#             before the rename carry ``"countersigned-observed"``, read as
#             ``"observed-only"``).
#       -65538 = ``cll-continuity`` (CLL -04 Receipt Requirements; OPTIONAL;
#             the private-use label is the placeholder for the IANA label
#             TBD1, and is never listed in ``crit``) -- the array
#             ``[status, checkpoint]``: status 0 for a log's first
#             checkpoint (``prev_size`` 0, no state held), status 1 for a
#             checkpoint continuity-checked against the state this witness
#             holds; ``checkpoint`` is the SHA-256 of the checkpoint's
#             Sig_structure. Present only for a ``POST /checkpoints`` COSE
#             registration of those two cases, and absent for a copy of an
#             earlier checkpoint signed again, a start of history, a
#             proof-less ``registered`` one and the JSON wire form.
#             Distinct from ``grade`` above (the SUBMITTER's accumulator
#             credibility) -- this is the WITNESS's own continuity claim.
#   unprotected map = {396: {-1: [inclusion_bstr]}}
#       396 = vdp (verifiable-data-proofs); key -1 = inclusion-proofs array
#       inclusion_bstr = cbor(  [tree_size, leaf_index, [<audit-path 32B bstrs>]] )
#   payload  = nil  (DETACHED; the CT root is the external_aad-free Sig payload)
#   signature = Ed25519 over Sig_structure ["Signature1", protected, b"", root]
#
# iat + grade + continuity land in the PROTECTED header (not unprotected, not
# the response body alone) precisely because Sig_structure covers the
# protected bstr -- neither
# claim was signed before this, so a receipt could be replayed with a
# different witness time or grade without invalidating the signature.
# ``grade`` and ``continuity`` are OPTIONAL (``None`` omits the key entirely).
_COSE_ALG_LABEL = 1          # protected: algorithm
_COSE_ALG_EDDSA = -19        # Ed25519 (RFC 9864); -8 is the deprecated EdDSA code point older receipts carry
_COSE_ALG_ML_DSA_65 = -49    # ML-DSA-65 (RFC 9964): the explicit opt-in Receipt algorithm
_COSE_ALG_ML_DSA_87 = -50    # ML-DSA-87: what a CNSA 2.0 checkpoint's Receipt is always signed under
_ED25519_ALGS = (-8, -19)    # one family: -8 only on Receipts issued before the switch to -19
_COSE_VDS_LABEL = 395        # protected: verifiable-data-structure (vds)
_COSE_VDS_RFC9162_SHA256 = 1
_COSE_VDP_LABEL = 396        # unprotected: verifiable-data-proofs (vdp)
_COSE_VDP_INCLUSION_KEY = -1  # vdp map key for the inclusion-proofs array
_COSE_SIGN1_TAG = 18
_CWT_IAT = 6                 # RFC 8392 §3.1.6 "iat" claim, inside HDR_CWT_CLAIMS (15)
_CWT_ISS = 1                 # RFC 8392 §3.1.1 "iss" claim
_CWT_SUB = 2                 # RFC 8392 §3.1.2 "sub" claim
_COSE_KID_LABEL = 4          # protected: key identifier (RFC 9052 §3.1)
_COSE_GRADE_LABEL = -65537   # protected: private-use witness grade label
_COSE_CONTINUITY_LABEL = -65538  # protected: private-use witness continuity assertion
#: ``cll-continuity`` status values (CLL -04 Receipt Requirements).
CONTINUITY_STATUS_FIRST_CHECKPOINT = 0
CONTINUITY_STATUS_CHECKED = 1


def build_cose_receipt(
    *,
    tree_size: int,
    leaf_index: int,
    audit_path: list[bytes],
    root: bytes,
    sign: callable,
    iat: int,
    grade: str | None = None,
    continuity: tuple[int, bytes] | None = None,
    iss: str | None = None,
    sub: str | None = None,
    kid: bytes | None = None,
    alg: int = _COSE_ALG_EDDSA,
) -> bytes:
    """Assemble a SCITT COSE Receipt (COSE_Sign1, tag 18) -- ~the scitt-cose shape.

    Args:
      tree_size:  RFC6962 tree size the inclusion proof is against.
      leaf_index: 0-based index of the registered statement's leaf.
      audit_path: ordered RFC6962 sibling hashes, each RAW 32 bytes.
      root:       CT Merkle root, RAW 32 bytes -- the DETACHED signed payload.
      sign:       callable(bytes) -> bytes producing the raw signature over the COSE
                  Sig_structure (the authority key; ML-DSA under ``alg`` -49 or -50).
      alg:        the COSE algorithm the Receipt is signed under: -19 (Ed25519, the
                  default), -49 (ML-DSA-65) or -50 (ML-DSA-87), capsule-anchor#201.
      iat:        witness-observed registration time (seconds since epoch),
                  signed into the protected CWT claims map (label 15, claim 6)
                  as an untagged integer. Required: CLL -04 makes it
                  mandatory in every checkpoint Receipt.
      grade:      this witness's qualitative grade string, signed into the
                  protected header (label -65537) when given. ``None`` omits
                  it -- same as an un-enrolled submitter today.
      continuity: ``(status, checkpoint_digest)``: the ``cll-continuity``
                  assertion, signed into the protected header (label -65538)
                  as ``[status, bstr .size 32]`` when given. ``None`` omits
                  it (see the module-level wire spec for which
                  registrations carry it).
      iss, sub:   the CWT ``iss`` / ``sub`` claims, signed into the same
                  protected claims map as ``iat``; ``kid``: the authority
                  key's identifier (protected label 4). RFC 9943 §6 makes all
                  three MUST on a Receipt (``kid`` because this Receipt names
                  its key by neither ``x5t`` nor ``x5chain``), and
                  ``register_signed_statement_full`` always passes them.
                  ``None`` omits each (the pre-#104 wire shape).

    Returns the tagged COSE_Sign1 CBOR bytes. See the module-level wire spec.
    """
    protected = {_COSE_ALG_LABEL: alg, _COSE_VDS_LABEL: _COSE_VDS_RFC9162_SHA256}
    claims: dict = {}
    if iss is not None:
        claims[_CWT_ISS] = iss
    if sub is not None:
        claims[_CWT_SUB] = sub
    if isinstance(iat, bool) or not isinstance(iat, int):
        raise TypeError("iat must be an integer number of seconds")
    claims[_CWT_IAT] = iat
    protected[HDR_CWT_CLAIMS] = claims
    if kid is not None:
        protected[_COSE_KID_LABEL] = kid
    if grade is not None:
        protected[_COSE_GRADE_LABEL] = grade
    if continuity is not None:
        status, checkpoint_digest = continuity
        if status not in (CONTINUITY_STATUS_FIRST_CHECKPOINT, CONTINUITY_STATUS_CHECKED) or len(checkpoint_digest) != 32:
            raise ValueError("cll-continuity is [0 or 1, 32-byte digest]")
        protected[_COSE_CONTINUITY_LABEL] = [status, bytes(checkpoint_digest)]
    protected_bstr = cbor2.dumps(protected)

    inclusion_bstr = cbor2.dumps([tree_size, leaf_index, list(audit_path)])
    unprotected = {_COSE_VDP_LABEL: {_COSE_VDP_INCLUSION_KEY: [inclusion_bstr]}}

    # RFC9052 sec 4.4 Sig_structure for COSE_Sign1: detached payload is the root.
    sig_structure = cbor2.dumps(["Signature1", protected_bstr, b"", root])
    signature = sign(sig_structure)

    # Detached payload => payload field is nil in the COSE_Sign1 array.
    cose_sign1 = cbor2.CBORTag(
        _COSE_SIGN1_TAG, [protected_bstr, unprotected, None, signature]
    )
    return cbor2.dumps(cose_sign1)


# --- entry_hash derivation (entry-identity-second-rule-sweep, Option 1) -----
#
# ``entry_hash`` is the dedup/idempotency key for ``register_signed_statement``
# AND -- per the documented interop contract -- the hex a verifier recomputes
# the RFC6962 CT leaf from (``SHA256(0x00 || bytes.fromhex(entry_hash))``, see
# ``ct_leaf_payload``'s SCITT case). Those two roles are the SAME stored field
# in this codebase (``TransparencyLogEntry.payload_hash``), so fixing the
# entry-identifier necessarily moves the leaf preimage with it -- they cannot
# be split without breaking offline verification for one of the two roles.
#
# Hashing the FULL COSE_Sign1 envelope (signature bytes included) is not a
# function of the signing act: for any valid ECDSA ``(r, s)``, ``(r, n-s)``
# also verifies (SEC1 v2.0 SS4.1.3), so a malleated twin of one act used to
# register as a second, distinct entry (and a second, distinct leaf). The fix
# hashes the RFC9052 SS4.4 ``Sig_structure`` instead (excludes the signature
# field), when the submitted bytes are a well-formed COSE_Sign1 with an
# embedded (non-detached) payload -- exactly the shape a real Signed Statement
# submission has. Bytes that are not a parseable COSE_Sign1 (e.g. the
# ``/v1/digest`` surface's raw digest bytes, which were never a signed
# structure) keep hashing the legacy full bytes -- there is no signature to be
# malleable, and no behavior change for that surface. Historical leaves
# (append-only, immutable) keep whatever preimage they were minted with; only
# NEW registrations of a parseable COSE_Sign1 move to the new scheme.

ENTRY_HASH_SCHEME_SIG_STRUCTURE = "sig_structure"
ENTRY_HASH_SCHEME_LEGACY = "legacy"


def _decode_cose_sign1(data: bytes) -> tuple[bytes, dict, bytes | None, bytes] | None:
    """Best-effort COSE_Sign1 (CBOR tag 18) decode. Returns ``None`` on anything
    that isn't a well-formed 4-element Sign1 array -- never raises."""
    try:
        tagged = cbor2.loads(data)
    except Exception:  # noqa: BLE001 - untrusted input, any decode failure -> None
        return None
    if not isinstance(tagged, cbor2.CBORTag) or tagged.tag != _COSE_SIGN1_TAG:
        return None
    arr = tagged.value
    # cbor2 decodes CBOR arrays as list or tuple depending on nesting context,
    # and CBOR maps as dict or its internal frozendict -- accept both shapes.
    if not (isinstance(arr, (list, tuple)) and len(arr) == 4):
        return None
    protected_bstr, unprotected, payload, signature = arr
    if not isinstance(protected_bstr, bytes) or not isinstance(signature, bytes):
        return None
    if not isinstance(unprotected, collections.abc.Mapping):
        return None
    if payload is not None and not isinstance(payload, bytes):
        return None
    return protected_bstr, dict(unprotected), payload, signature


def _same_checkpoint(record: dict, cp: dict) -> bool:
    """Whether the read-surface ``record`` of ``cp``'s position states what ``cp`` states: the
    same root, previous state, time and key."""
    return (
        (record["root"], record["prev_size"], record["timestamp"], record["key_id"], record["key_alg"])
        == (cp["root"], cp["prev_size"], cp["timestamp"], cp["key_id"], cp.get("key_alg"))
        and (cp["prev_size"] == 0 or record["prev_root"] == cp["prev_root"])
    )


def _receipt_asserts_continuity(receipt: bytes, sig_digest: str) -> bool:
    """True when ``receipt`` (this witness's own COSE Receipt) carries a
    ``cll-continuity`` assertion naming the checkpoint whose Sig_structure
    digest is ``sig_digest`` (hex)."""
    decoded = _decode_cose_sign1(receipt)
    if decoded is None:
        return False
    try:
        protected = cbor2.loads(decoded[0]) if decoded[0] else {}
    except Exception:  # noqa: BLE001 - our own bytes, but never raise on a decode
        return False
    assertion = protected.get(_COSE_CONTINUITY_LABEL) if isinstance(protected, collections.abc.Mapping) else None
    return (
        isinstance(assertion, (list, tuple))
        and len(assertion) == 2
        and isinstance(assertion[1], bytes)
        and assertion[1].hex() == sig_digest
    )


def checkpoint_statement_ids(cose_bytes: bytes) -> tuple[str, str] | None:
    """``(statement_id, sig_digest)`` of a COSE_Sign1 with an embedded payload,
    both hex, or ``None`` for anything else.

    ``statement_id`` is the SHA-256 of the CBOR array ``[protected, payload,
    signature]`` of its three byte strings: CLL -04's resubmission test, which
    leaves the unprotected header out. ``sig_digest`` is the SHA-256 of the
    RFC 9052 Section 4.4 Sig_structure (empty external_aad): what
    ``cll-continuity`` names and what tells a copy signed again from another
    checkpoint."""
    decoded = _decode_cose_sign1(cose_bytes)
    if decoded is None or decoded[2] is None:
        return None
    protected_bstr, _unprotected, payload, signature = decoded
    statement_id = hashlib.sha256(cbor2.dumps([protected_bstr, payload, signature])).hexdigest()
    sig_digest = hashlib.sha256(cbor2.dumps(["Signature1", protected_bstr, b"", payload])).hexdigest()
    return statement_id, sig_digest


def _receipt_grade(receipt: bytes) -> str | None:
    """The grade signed into ``receipt`` (this witness's own COSE Receipt,
    protected label -65537), or ``None`` when it carries none."""
    decoded = _decode_cose_sign1(receipt)
    if decoded is None:
        return None
    try:
        protected = cbor2.loads(decoded[0]) if decoded[0] else {}
    except Exception:  # noqa: BLE001 - our own bytes, but never raise on a decode
        return None
    return protected.get(_COSE_GRADE_LABEL) if isinstance(protected, collections.abc.Mapping) else None


def _peek_unauthenticated_subject(protected: dict) -> str | None:
    """Structurally read the CWT ``sub`` claim (RFC 9597 label 15, CWT claim
    2) out of an ALREADY-DECODED protected header, without any signature
    check -- same discipline as ``checkpoint_cose.py``'s
    ``_peek_unauthenticated_issuer``.

    Unlike the checkpoint witness path, the generic register-statement path
    never verifies a submitted statement's signature at all (see
    ``register_signed_statement_full``'s docstring: "we treat it as opaque
    bytes for anchoring purposes"), so there is no later step that
    re-derives an authenticated version of this value. The witness stores
    exactly what was claimed -- it is a witness, not a judge; anyone who
    later queries by subject must independently verify every record they
    pull before trusting it (mesh-adjudication-witness-registration's
    ``citation_unverified`` recompute step does exactly that).
    """
    claims = protected.get(HDR_CWT_CLAIMS)
    if not isinstance(claims, dict):
        return None
    sub = claims.get(CWT_SUB)
    if isinstance(sub, (bytes, bytearray)):
        return bytes(sub).decode("utf-8", errors="replace")
    return sub if isinstance(sub, str) else None


def _has_nul(value: str) -> bool:
    return "\x00" in value


def _has_surrogate(value: str) -> bool:
    return any("\ud800" <= c <= "\udfff" for c in value)


def _registered_here(prior: dict) -> bool:
    """Whether a statement record is ``POST /entries``'s: it keys a registration's Receipt by the
    entry hash, ``POST /checkpoints`` by the statement."""
    return prior["cache_key"] == prior["entry_hash"]


def _legacy_entry_hash(statement_bytes: bytes) -> str:
    return hashlib.sha256(statement_bytes).hexdigest()


def _entry_hash_preimage(statement_bytes: bytes) -> tuple[bytes, str]:
    """Return ``(preimage_bytes, scheme)``. ``entry_hash = SHA256(preimage_bytes).hex()``,
    and ``preimage_bytes`` is exactly what gets appended as the CT leaf's
    payload_hash input for this entry -- see the module comment above.
    """
    decoded = _decode_cose_sign1(statement_bytes)
    if decoded is not None:
        protected_bstr, _unprotected, payload, _signature = decoded
        if payload is not None:
            sig_structure = cbor2.dumps(["Signature1", protected_bstr, b"", payload])
            return sig_structure, ENTRY_HASH_SCHEME_SIG_STRUCTURE
    return statement_bytes, ENTRY_HASH_SCHEME_LEGACY


def compute_entry_hash(statement_bytes: bytes) -> tuple[str, str]:
    """Return ``(entry_hash_hex, scheme)`` for a submitted statement.

    Preferred scheme is ``sig_structure`` (malleability-immune). Falls back to
    ``legacy`` (full-envelope digest -- the pre-migration behavior, unchanged)
    when ``statement_bytes`` doesn't decode as a COSE_Sign1 with an embedded
    payload.
    """
    preimage, scheme = _entry_hash_preimage(statement_bytes)
    return hashlib.sha256(preimage).hexdigest(), scheme


# --- checkpoint witness surface (mmr-checkpoint artifact type) --------------
#
# A checkpoint capsule is just a Signed Statement -- the SCITT registration
# path anchors it with zero extra code. What this adds is WITNESS behavior:
# recognizing the checkpoint automatically from its (signed) payload, then
# checking it extends the log's own last-witnessed state before co-signing.
_ARTIFACT_TYPE_MMR_CHECKPOINT = "mmr-checkpoint"
_CHECKPOINT_REQUIRED_FIELDS = (
    "log_id",
    "key_id",
    "mmr_root",
    "mmr_size",
    "prev_size",
    "timestamp",
)


#: Joins a checkpoint's CWT ``iss`` and ``sub`` into the log key of a log whose
#: ``sub`` has no older key form (``checkpoint_cose.log_key``). No issuer on any
#: path that can name a log by free text may contain it.
LOG_KEY_SEP = "\x1f"

#: The longest checkpoint log key (``log_id``), in UTF-8 bytes, whatever form
#: it was named in. It is part of database index keys, which Postgres bounds.
MAX_LOG_KEY_BYTES = 1024

#: The longest CWT ``sub``, in UTF-8 bytes, of a Signed Statement: the subject
#: index's primary key holds it. A ``POST /checkpoints`` statement is bounded by
#: its log key instead, and its ``sub`` may be a few bytes longer than that.
MAX_STATEMENT_SUB_BYTES = 1024


# -- hash-parametrised peak fold and consistency check (CLL -05) -----------------------------
# ``cll.checkpoint.core`` folds and verifies SHA-256 logs only. CLL -05's CNSA 2.0
# profile makes the log an MMR_SHA384 log, whose nodes are 48 bytes and hashed with
# SHA-384, so the witness carries the same math for that one hash. SHA-256 logs still go
# through the imported CLL function unchanged.

_NODE_SIZE = {"sha256": 32, "sha384": 48}


def fold_peaks(hash_name: str, peak_hashes: list[bytes]) -> bytes:
    """Right-to-left pairwise fold of a commitment's peaks, no domain separator:
    the witness's single comparable root. The empty log is ``node size`` zero bytes."""
    if not peak_hashes:
        return bytes(_NODE_SIZE[hash_name])
    hashes = list(peak_hashes)
    while len(hashes) > 1:
        right = hashes.pop()
        left = hashes.pop()
        hashes.append(hashlib.new(hash_name, right + left).digest())
    return hashes[0]


def _containing_peak(pos: int, peak_positions: list[int]) -> int:
    for i, peak_pos in enumerate(peak_positions):
        if peak_pos - (2 ** (height_at(peak_pos) + 1) - 1) < pos <= peak_pos:
            return i
    return -1


def _path_to_peak(root_pos: int, height: int, target_pos: int) -> list[tuple[bool, int]]:
    """Bottom-up ``(target_is_right, parent_pos)`` from ``target_pos`` to the mountain
    root ``root_pos`` (a node at ``target_pos`` that is already the root has no steps)."""
    top_down: list[tuple[bool, int]] = []
    cur_root, cur_height = root_pos, height
    while cur_height > 0 and cur_root != target_pos:
        left_child = cur_root - 2**cur_height
        if target_pos <= left_child:
            top_down.append((False, cur_root))
            cur_root = left_child
        else:
            top_down.append((True, cur_root))
            cur_root = cur_root - 1
        cur_height -= 1
    top_down.reverse()
    return top_down


def verify_consistency(
    root_a: bytes, size_a: int, root_b: bytes, size_b: int, proof, hash_name: str = "sha256"
) -> bool:
    """CLL ``verify_consistency`` for a log whose hash is ``hash_name``: each old peak is
    carried into the new peak that contains it with ``interior = H(be64(pos + 1) || left
    || right)`` and both folded roots must match. False for any malformed input."""
    if hash_name == "sha256":
        return _verify_consistency_sha256(root_a, size_a, root_b, size_b, proof)
    size = _NODE_SIZE[hash_name]
    try:
        if len(root_a) != size or len(root_b) != size:
            return False
        if proof is None or proof.v != 1 or proof.kind != "consistency":
            return False
        if proof.size_a != size_a or proof.size_b != size_b or not 0 <= size_a <= size_b:
            return False
        old_positions, new_positions = _mmr_peaks(size_a), _mmr_peaks(size_b)
        if (
            len(proof.old_peaks) != len(old_positions)
            or len(proof.new_peaks) != len(new_positions)
            or len(proof.witness) != len(old_positions)
        ):
            return False

        def digest(value: str) -> bytes:
            raw = bytes.fromhex(value)
            if len(raw) != size:
                raise ValueError("wrong digest width")
            return raw

        old_peaks = [digest(h) for h in proof.old_peaks]
        new_peaks = [digest(h) for h in proof.new_peaks]
        if fold_peaks(hash_name, old_peaks) != root_a or fold_peaks(hash_name, new_peaks) != root_b:
            return False
        for i, pos in enumerate(old_positions):
            j = _containing_peak(pos, new_positions)
            if j == -1:
                return False
            path = _path_to_peak(new_positions[j], height_at(new_positions[j]), pos)
            siblings = proof.witness[i]
            if len(siblings) != len(path):
                return False
            acc = old_peaks[i]
            for (target_is_right, parent_pos), sibling in zip(path, siblings, strict=True):
                sib = digest(sibling)
                left, right = (sib, acc) if target_is_right else (acc, sib)
                acc = hashlib.new(hash_name, (parent_pos + 1).to_bytes(8, "big") + left + right).digest()
            if acc != new_peaks[j]:
                return False
        return True
    except Exception:  # noqa: BLE001 -- any malformed proof is simply not a proof
        return False


class SubjectRefusedError(ValueError):
    """A Signed Statement's CWT ``sub`` cannot be indexed (400)."""


class CheckpointPayloadError(ValueError):
    """A statement self-declared ``artifact_type: mmr-checkpoint`` but its
    payload doesn't match the accepted shape. This is a caller error (400),
    not a silent pass-through -- a statement that CLAIMS to be a checkpoint
    and isn't well-formed must not register as an opaque, unwitnessed one."""


class RollbackError(RuntimeError):
    """A checkpoint is inconsistent with the log's last witnessed checkpoint
    (non-monotonic size, or doesn't chain from it). Registration MUST be
    refused before any log append / countersignature -- never co-sign a
    rollback or fork."""


class ContinuityMismatchError(RollbackError):
    """A ``POST /checkpoints`` submission carries a ``consistency_proof`` but
    fails one of the stage-2 two-check continuity gate's checks against THIS
    witness's own last-accepted checkpoint for ``log_id``:

    (a) the submitted ``prev_size``/``prev_root`` do not equal the witness's
        own last-accepted ``(mmr_size, mmr_root)`` for ``log_id`` (fork
        detection -- field equality); or
    (b) ``cll.checkpoint.core.verify_consistency`` rejects the proof against
        that same last-accepted state (extension-proof failure -- field
        equality alone would accept a rewritten tree with honest-looking
        ``prev_*`` fields, since the checkpoint's signature covers the LIE,
        not the truth of the claim).

    Refuse-on-mismatch on EITHER check: registration MUST be refused before
    any log append / counter-signature -- treated as evidence of log
    mutation, never retried. Carries the witness's OWN last-accepted
    ``(mmr_size, root)`` so an honest client that skipped a cadence (or
    submitted out of order) can re-prove FROM the witness's view rather than
    its own stale ``prev``."""

    def __init__(
        self, message: str, *, last_accepted_mmr_size: int, last_accepted_root: str
    ) -> None:
        super().__init__(message)
        self.last_accepted_mmr_size = last_accepted_mmr_size
        self.last_accepted_root = last_accepted_root


class DuplicateCheckpointError(RuntimeError):
    """A resubmission of a checkpoint statement this witness already
    registered, whose Receipt it no longer holds (the Receipt cache was
    pruned, ``CAPSULE_ANCHOR_ENTRY_RETENTION``). CLL -04 lets the service
    refuse it as a duplicate, never as log mutation: nothing is registered
    and no state changes. The refusal names nothing about the log."""

    code = "duplicate_statement"


class ConsistencyProofRequiredError(ContinuityMismatchError):
    """A ``POST /checkpoints`` submission for a NATIVE CLL log (COSE wire,
    not a foreign accumulator) that this witness has already accepted a
    checkpoint for, but which carries no ``consistency_proof``. Raised only
    when the consistency-proof policy is ``enforce`` (see
    ``CONSISTENCY_PROOF_POLICIES``).

    ``code`` is the stable, machine-readable name of the refusal. The
    message tells a node that lost its local state what to do: a log that
    restarted from empty cannot prove it extends what this witness accepted,
    so it must start a NEW ``log_id`` rather than reuse the old one."""

    code = "consistency_proof_required"


def _is_raw_key_hex(value: str, key_alg: int | None = None) -> bool:
    """A stored ``key_id`` of 32 bytes in hex, as the COSE path stores it (an
    Ed25519 key, or an ML-DSA key's thumbprint), not a self-asserted label. The
    CNSA 2.0 profile's 48-byte SHA-384 thumbprint counts only with ``key_alg`` -50:
    a 96-hex legacy label carries no ``key_alg`` and binds nothing."""
    if not all(c in "0123456789abcdef" for c in value):
        return False
    return len(value) == 64 or (len(value) == 96 and key_alg == -50)


class LogKeyMismatchError(RollbackError):
    """A ``POST /checkpoints`` checkpoint for an UNENROLLED ``log_id`` this
    witness already holds, signed by a key other than the one that signed
    that log's first accepted checkpoint (capsule-anchor#110, ruling u226:
    a log's checkpoints answer only the log's own key). Refused before any
    continuity check, so the refusal never names the log's size, root or
    time, and a stranger can neither read the log's tip from a 409 body nor
    plant an equivocation or a newer record under another key's log id.

    An enrolled ``log_id`` never raises this: its pinned key already
    decides (``submitters.py``), and rotating the pin is operator config."""

    code = "log_key_mismatch"


#: ``AnchorerService(consistency_proof_policy=...)`` / env
#: ``CAPSULE_ANCHOR_REQUIRE_CONSISTENCY_PROOF``: what this witness does with a
#: NATIVE log's later checkpoint (its ``log_id`` already accepted) that
#: carries no ``consistency_proof``.
#:
#: * ``off``: accept it, graded ``registered`` (the stage-2 behavior).
#: * ``warn``: accept it exactly as ``off``, but log the refusal ``enforce``
#:   WOULD have made and count it per ``log_id``
#:   (``AnchorerService.consistency_proof_would_refuse``).
#: * ``enforce``: refuse it with ``ConsistencyProofRequiredError`` (409).
#:
#: A foreign accumulator (enrolled ``accumulator: foreign``, graded
#: ``observed-only``) and the JSON wire form are NEVER subject to
#: this policy: this witness cannot verify their accumulator, so they send no
#: proof and stay observed-only.
CONSISTENCY_PROOF_POLICY_OFF = "off"
CONSISTENCY_PROOF_POLICY_WARN = "warn"
CONSISTENCY_PROOF_POLICY_ENFORCE = "enforce"
CONSISTENCY_PROOF_POLICIES = (
    CONSISTENCY_PROOF_POLICY_OFF,
    CONSISTENCY_PROOF_POLICY_WARN,
    CONSISTENCY_PROOF_POLICY_ENFORCE,
)
DEFAULT_CONSISTENCY_PROOF_POLICY = CONSISTENCY_PROOF_POLICY_ENFORCE


def parse_checkpoint_payload(payload: bytes | None) -> dict | None:
    """Return the checkpoint witness fields if ``payload`` is a self-declared
    ``mmr-checkpoint`` submission, else ``None`` (unknown/other type -- the
    caller registers it exactly as before, with no witness behavior).

    Raises ``CheckpointPayloadError`` only when ``artifact_type`` explicitly
    claims ``mmr-checkpoint`` but the required fields are missing or malformed.
    """
    if payload is None:
        return None
    try:
        obj = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(obj, dict) or obj.get("artifact_type") != _ARTIFACT_TYPE_MMR_CHECKPOINT:
        return None

    missing = [k for k in _CHECKPOINT_REQUIRED_FIELDS if k not in obj]
    if missing:
        raise CheckpointPayloadError(
            f"mmr-checkpoint payload missing required field(s): {missing}"
        )

    log_id, key_id, mmr_root, mmr_size, prev_size, timestamp = (
        obj["log_id"],
        obj["key_id"],
        obj["mmr_root"],
        obj["mmr_size"],
        obj["prev_size"],
        obj["timestamp"],
    )
    if not isinstance(log_id, str) or not log_id:
        raise CheckpointPayloadError("log_id must be a non-empty string")
    if LOG_KEY_SEP in log_id:
        raise CheckpointPayloadError("log_id must not contain U+001F")
    # JSON can spell a lone surrogate, which no store can hold.
    for name, value in (("log_id", log_id), ("key_id", key_id), ("timestamp", timestamp)):
        if isinstance(value, str) and _has_surrogate(value):
            raise CheckpointPayloadError(f"{name} must be valid Unicode text")
    if not isinstance(key_id, str) or not key_id:
        raise CheckpointPayloadError("key_id must be a non-empty string")
    if (
        not isinstance(mmr_root, str)
        or len(mmr_root) != 64
        or not all(c in "0123456789abcdefABCDEF" for c in mmr_root)
    ):
        raise CheckpointPayloadError("mmr_root must be a 64-char hex string (32 bytes)")
    if isinstance(mmr_size, bool) or not isinstance(mmr_size, int) or mmr_size <= 0:
        raise CheckpointPayloadError("mmr_size must be a positive integer")
    if isinstance(prev_size, bool) or not isinstance(prev_size, int) or prev_size < 0:
        raise CheckpointPayloadError("prev_size must be a non-negative integer")
    if not isinstance(timestamp, str) or not timestamp:
        raise CheckpointPayloadError("timestamp must be a non-empty string")
    if prev_size >= mmr_size:
        raise CheckpointPayloadError("prev_size must be strictly less than mmr_size")

    return {
        "log_id": log_id,
        "key_id": key_id,
        "mmr_root": mmr_root.lower(),
        "mmr_size": mmr_size,
        "prev_size": prev_size,
        "timestamp": timestamp,
    }


# --- checkpoint-only witness surface (POST /checkpoints) --------------------
#
# A SEPARATE, stricter surface from the ``mmr-checkpoint`` recognition above:
# where ``register_signed_statement_full`` accepts any Signed Statement and
# only *optionally* notices a checkpoint, this route accepts the CLL
# (Checkpointed Local Log, draft-mih-scitt-checkpointed-local-log)
# ``CheckpointRecord`` wire shape directly -- {v, kind, log_id, mmr_size,
# root, prev_size, prev_root, key_id, timestamp, signature} -- and refuses
# anything else outright. It additionally verifies the checkpoint's own
# Ed25519 signature server-side before ever counter-signing -- something the
# ``mmr-checkpoint`` payload path above does not do.
#
# STAGE 2: registration is
# dispatched as a bare digest (see ``AnchorerService.witness_checkpoint``),
# which never decodes as a COSE_Sign1, so it can never trigger the LEGACY
# ``_check_checkpoint_consistency`` (that method stays scoped to the
# ``mmr-checkpoint`` payload path above, unchanged). This route instead
# threads its own parsed ``cp`` dict through ``register_signed_statement_full``
# via the ``checkpoint_continuity`` parameter, which runs
# ``_check_checkpoint_continuity`` INSIDE the same lock as the statement
# cache-check + log append -- see that method's docstring for the two-check
# design.
_CHECKPOINT_RECORD_FIELDS = (
    "v",
    "kind",
    "log_id",
    "mmr_size",
    "root",
    "prev_size",
    "prev_root",
    "key_id",
    "timestamp",
)

#: Unknown ``log_id`` -- nothing to be consistent with, no continuity implied.
CONTINUITY_GRADE_FIRST_SEEN = "first-seen"
#: Known ``log_id`` but no ``consistency_proof`` was submitted -- registered
#: only, exactly like stage 1; NEVER refused for lack of proof (clients that
#: predate stage 2 keep working). This witness's own chain-tip state is NOT
#: advanced by a "registered" acceptance -- see ``_check_checkpoint_continuity``.
CONTINUITY_GRADE_REGISTERED = "registered"
#: Known ``log_id``, ``consistency_proof`` present, BOTH checks passed:
#: prev_* field-equality against this witness's own last-accepted checkpoint,
#: AND ``cll.checkpoint.core.verify_consistency`` of the proof itself.
CONTINUITY_GRADE_WITNESSED = "continuity-witnessed"


class NotACheckpointError(ValueError):
    """The submitted artifact is not a well-formed CLL checkpoint record
    (draft-mih-scitt-checkpointed-local-log): a required field is missing,
    ``kind`` isn't ``"mmr_checkpoint"``, or a field is malformed. Raised
    BEFORE any signature check or log write -- this surface registers
    checkpoints only, nothing else."""


class CheckpointSignatureError(ValueError):
    """A structurally well-formed checkpoint whose ``signature`` does not
    verify as an Ed25519 signature by ``key_id`` (the raw public key, hex)
    over the checkpoint's own signing body. Never counter-signed."""


def _checkpoint_signing_body(cp: dict) -> bytes:
    """Canonical bytes a checkpoint's ``signature`` covers -- MUST match
    ``capsule_emit.checkpoint.emit.CheckpointRecord.signing_body()`` byte
    for byte (sorted-key, compact-separator JSON) or every signature this
    surface receives fails to verify."""
    return _canonical({k: cp[k] for k in _CHECKPOINT_RECORD_FIELDS})


def _checkpoint_digest(cp: dict) -> str:
    """64-char hex sha256 of the signing body -- what gets registered with
    the CT log, mirroring ``CheckpointRecord.digest()``."""
    return hashlib.sha256(_checkpoint_signing_body(cp)).hexdigest()


@dataclass
class StatementRegistration:
    """Full result of registering a Signed Statement -- superset of the
    ``(receipt, entry_hash, leaf_index, tree_size)`` tuple ``register_signed_statement``
    returns for backward compatibility."""

    receipt: bytes
    entry_hash: str
    leaf_index: int
    tree_size: int
    entry_hash_scheme: str
    checkpoint_witness: dict | None = field(default=None)
    #: The CWT `subject` claim the statement carried at registration, if
    #: any -- surfaced so a caller can confirm what was actually indexed.
    #: Never authenticated (see `_peek_unauthenticated_subject`); `None`
    #: for a statement that declared no subject (unindexed, unchanged
    #: registration behavior).
    subject: str | None = field(default=None)
    #: Stage-2 continuity grade for a ``POST /checkpoints`` registration --
    #: one of ``CONTINUITY_GRADE_FIRST_SEEN`` / ``_REGISTERED`` / ``_WITNESSED``
    #: -- ``None`` for every non-checkpoint registration (this witness's
    #: qualitative continuity claim, distinct from the enrolled-submitter
    #: ``grade`` above, which describes the SUBMITTER's own accumulator
    #: credibility, not this witness's OWN chain-tip check). See
    #: ``AnchorerService._check_checkpoint_continuity``.
    continuity_grade: str | None = field(default=None)
    #: ``register_checks=count`` only: ``(code, detail)`` of what ``refuse`` would have raised.
    would_refuse: tuple[str, str] | None = field(default=None)
    #: The grade signed into ``receipt`` (protected label -65537), exactly as
    #: those bytes carry it: the ``grade`` passed in for a new registration,
    #: or the stored grade for a resubmission that returns the cached
    #: receipt. A receipt issued before the ``observed-only`` rename keeps
    #: ``countersigned-observed`` here, so a response never reports a label
    #: its own receipt does not carry.
    receipt_grade: str | None = field(default=None)


def _now() -> datetime:
    return datetime.now(UTC)


def _canonical(obj: dict) -> bytes:
    """Deterministic JSON encoding for anything we sign/hash.

    Sorted keys + compact separators so the tenant, authority, and any external
    monitor recompute byte-identical payloads.
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def countersign_payload(
    tenant_id: str, root_hash: str, seq_range: tuple[int, int], attested_at: datetime
) -> bytes:
    """Canonical bytes the authority signs to countersign a root.

    Exported so relying parties / monitors can reconstruct exactly what was
    signed and verify it against the authority public key.
    """
    return _canonical(
        {
            "tenant_id": tenant_id,
            "root_hash": root_hash,
            "seq_from": seq_range[0],
            "seq_to": seq_range[1],
            "attested_at": attested_at.isoformat(),
        }
    )


def tree_head_payload(log_index: int, payload_hash: str, prev_log_hash: str | None) -> bytes:
    """Canonical bytes the log signs for the hash-chain head at ``log_index``.

    The tree head folds the new leaf's ``payload_hash`` into the previous head
    hash -- the original append-only chain. ``log_signature`` is taken over this.
    PRESERVED unchanged for backward compatibility with existing monitors.
    """
    return _canonical(
        {
            "log_index": log_index,
            "payload_hash": payload_hash,
            "prev_log_hash": prev_log_hash,
        }
    )


def ct_leaf_payload(entry: TransparencyLogEntry) -> bytes:
    """Canonical leaf bytes a log entry contributes to the RFC6962 CT tree.

    Deterministic over the entry's stable, content-free fields so any external
    monitor that pulls ``transparency_log()`` recomputes byte-identical CT leaf
    hashes (and thus the same STH root). Exported for that reason.

    SCITT EXCEPTION (interop contract): for ``scitt_statement`` entries the CT
    leaf preimage is the RAW 32-byte ``SHA256(statement_bytes)`` (i.e.
    ``bytes.fromhex(entry.payload_hash)``), NOT this JSON record. Combined with
    ``ct.leaf_hash`` (which prepends the RFC6962 ``0x00`` prefix) this yields the
    Merkle leaf ``SHA256(0x00 || SHA256(statement_bytes))`` -- the exact leaf the
    the open verifier (``verify_scitt_receipt`` / ``scitt-cose``) recomputes.
    """
    if entry.kind == _LOG_KIND_SCITT:
        return bytes.fromhex(entry.payload_hash)
    return _canonical(
        {
            "log_index": entry.log_index,
            "kind": entry.kind,
            "payload_hash": entry.payload_hash,
            "prev_log_hash": entry.prev_log_hash,
            "logged_at": entry.logged_at.isoformat(),
        }
    )


def ct_leaf_hash(entry: TransparencyLogEntry) -> str:
    """RFC6962 leaf hash for a transparency-log entry."""
    return ct.leaf_hash(ct_leaf_payload(entry))


def sth_payload(tree_size: int, root_hash: str, timestamp: datetime) -> bytes:
    """Canonical bytes the authority signs for a signed tree head of the RFC 6962 tree.

    Exported so a monitor reconstructs exactly what was signed and verifies the
    STH signature against the authority public key.
    """
    return _canonical(
        {
            "tree_size": tree_size,
            "root_hash": root_hash,
            "timestamp": timestamp.isoformat(),
        }
    )


def receipt_rules() -> dict:
    """How a verifier checks this service's COSE Receipts, as published by
    ``GET /transparency/registration-policy`` (capsule-anchor#124).

    Built from the same constants ``build_cose_receipt`` and
    ``_entry_hash_preimage`` use, so the published rule follows the code.
    The instance's key (``key``) is added by the endpoint.
    """
    return {
        "format": f"COSE Receipt (RFC 9942): COSE_Sign1, CBOR tag {_COSE_SIGN1_TAG}, payload nil (detached)",
        "verifiable_data_structure": {
            "label": _COSE_VDS_LABEL,
            "value": _COSE_VDS_RFC9162_SHA256,
            "name": "RFC9162_SHA256",
            "reference": "RFC 9942 Section 5.1",
        },
        "entry": {
            "scheme": "apply the rule the registration response's entry_hash_scheme names; entry_hash is "
            "the hex of the 32-byte entry. POST /entries returns the bare Receipt (no response body to carry "
            "a scheme): its entry is always the legacy rule, SHA-256 of the posted bytes or, for a Receipt "
            "countable_entries describes, of those bytes with the unprotected header emptied",
            ENTRY_HASH_SCHEME_SIG_STRUCTURE: (
                "entry = SHA-256 of the RFC 9052 Section 4.4 Sig_structure [\"Signature1\", protected, h'', "
                "payload], built from the registered COSE_Sign1's own protected header bytes and embedded "
                "payload; its signature is not included. New registrations of a COSE_Sign1 with an embedded "
                "payload use this rule"
            ),
            ENTRY_HASH_SCHEME_LEGACY: (
                "entry = SHA-256 of the registered bytes. Used for bytes that are not a COSE_Sign1 with an "
                "embedded payload, and kept by entries registered before the sig_structure rule, whose "
                "resubmission returns the original receipt"
            ),
            "registered_bytes": {
                "POST /transparency/register-statement": "the submitted Signed Statement",
                "POST /checkpoints": "the 32-byte checkpoint digest, not the submitted COSE or JSON (legacy "
                "rule); see checkpoint_record",
                "POST /register and POST /v1/digest": "the 32 raw bytes of the submitted capsule_id or digest "
                "(legacy rule)",
                "POST /entries": "the posted COSE_Sign1 checkpoint statement, exactly as posted (legacy rule): "
                "entry = SHA-256 of those bytes, the History anchor of the checkpoint (capsule-anchor#207)",
            },
            "checkpoint_record": {
                "digest": "SHA-256 of the JSON of the nine-field record {v, kind, log_id, mmr_size, root, "
                "prev_size, prev_root, key_id, timestamp}: keys sorted, separators \",\" and \":\", no "
                "whitespace, and every non-ASCII character escaped as \\uXXXX (a UTF-16 surrogate pair above "
                "U+FFFF), so the bytes are ASCII",
                "from_cose": (
                    "the statement's payload is a CBOR claims map. v: 1; kind: \"mmr_checkpoint\"; log_id: the "
                    "CWT iss when the CWT sub is the iss, or the iss followed by # and digits; the CWT sub when it is the "
                    "iss followed by /logs/ and digits; else the iss, U+001F and the sub (CLL: the log is (iss, sub)), "
                    "which therefore shows in the public read of a log; mmr_size: claims log_size; prev_size: claims prev_size; root: lowercase hex of the "
                    "fold of claims commitment; prev_root: the same over claims prev_commitment (see fold); key_id: for Ed25519 (alg -8, -19) lowercase hex of the raw 32-byte key the signature was "
                    "checked under (an enrolled log's pinned key, else the kid), and for ML-DSA (-49, -50) of the "
                    "kid, the SHA-256 thumbprint of the key (RFC 9679, RFC 9964; the SHA-384 thumbprint, 96 hex characters, for an ML-DSA-87 "
                    "statement of the CNSA 2.0 profile, whose log is an MMR_SHA384 log), so key_id alone does not say which of "
                    "the two it is: read the statement's alg; timestamp: claims issued_at as "
                    "given"
                ),
                "fold": (
                    "commitment and prev_commitment are CBOR byte strings whose content is itself a CBOR array "
                    "of 32-byte peak hashes: decode the byte string's content. While more than one peak remains, "
                    "pop the last (right) and the one before it (left) and push SHA-256(right || left); the one "
                    "left is the root, and an encoded empty array gives 32 zero bytes. For a log that is not an enrolled foreign accumulator (a receipt whose grade is not "
                    "observed-only), a byte string whose "
                    "length is 32 times the number of peaks of its size (CLL -04) is instead the peaks "
                    "concatenated, tallest first, with no length prefix: split it into 32-byte peaks and "
                    "fold them the same way. The empty log (log_size 0) has a zero-length commitment, "
                    "whose root is 32 zero bytes. An absent or empty "
                    "prev_commitment byte string gives prev_root \"\". A statement of the CNSA 2.0 profile (ML-DSA-87 with "
                    "a 48-byte kid) is over an MMR_SHA384 log: its peaks are 48 bytes, it uses only the concatenated "
                    "form, the fold uses SHA-384 in place of SHA-256, the empty log's root is 48 zero bytes, and "
                    "root and prev_root are 96 hex characters. A log has one hash: a checkpoint that mixes the two "
                    "is refused"
                ),
                "from_json": "the nine fields under the names the log's enrollment maps; root and prev_root "
                "lowercased",
            },
        },
        "leaf": "SHA-256(0x00 || entry) over the 32-byte entry: the RFC 9162 Section 2.1.1 leaf hash",
        "ml_dsa": {
            "default": "Ed25519 (-19): a Receipt is ML-DSA only on request, or for a CNSA 2.0 checkpoint",
            "request": "send Receipt-Alg: ML-DSA-65 on POST /register, POST /v1/digest or POST "
            "/transparency/register-statement for an ML-DSA-65 (-49) Receipt; Receipt-Alg: Ed25519 is the "
            "default; any other value is a 400; POST /checkpoints takes no Receipt-Alg",
            "cnsa_2_0": "the Receipt of a CNSA 2.0 checkpoint (ML-DSA-87 with a 48-byte SHA-384 kid) is always "
            "ML-DSA-87 (-50) with a SHA-384 thumbprint kid; without that key the registration is refused (501), "
            "never answered under another algorithm",
            "already_registered": "asking for ML-DSA-65 on a statement already registered returns an ML-DSA-65 "
            "Receipt over the same leaf and registration time, and asking again returns those same bytes; the "
            "Ed25519 Receipt stays available (GET /entries/{id}; ?alg=ML-DSA-65 reads the ML-DSA-65 one)",
            "kid": "protected label 4: the RFC 9679 COSE Key Thumbprint of the AKP key (raw bytes: 32 with "
            "SHA-256 for -49, 48 with SHA-384 for -50), not the text kid of an Ed25519 Receipt",
            "signature": "ML-DSA with the empty context string (RFC 9964 Section 5): 3309 bytes for -49, 4627 for -50",
            "key": "the AKP COSE_Key {1: 7, 2: kid, 3: alg, -1: pub} in GET /.well-known/scitt-keys (and by kid "
            "at /.well-known/scitt-keys/{kid}); listed under key.ml_dsa here",
        },
        "checkpoint_keys": {
            "what": "GET /checkpoint-keys/{kid} (the checkpoint's kid in hex, 64 or 96 characters) returns, as "
            "an AKP COSE_Key, the ML-DSA public key this witness verified a registered checkpoint under (RFC 9943 "
            "Section 5.1.1.2: collateral data, since an ML-DSA kid is only a thumbprint); GET /checkpoints/{log_id} "
            "carries it as key_b64url for the record's own key",
            "trust": "the witness asserts no producer identity (CLL -05: a first registration may come from an "
            "impersonator): an Auditor recomputes the thumbprint (it must equal kid), verifies the checkpoint "
            "under the key, and decides for itself whether that key is the log's producer",
            "older_records": "a checkpoint registered before keys were kept has none until a new registration "
            "verifies under the same kid; 404 until then",
        },
        "protected_header": {
            "alg": f"{_COSE_ALG_LABEL}: {_COSE_ALG_EDDSA} (Ed25519, RFC 9864; Receipts issued before the switch carry -8), "
            f"or {_COSE_ALG_ML_DSA_65} (ML-DSA-65) or {_COSE_ALG_ML_DSA_87} (ML-DSA-87) as the ml_dsa rule says",
            "vds": f"{_COSE_VDS_LABEL}: {_COSE_VDS_RFC9162_SHA256}",
            "kid": f"{_COSE_KID_LABEL}: for an Ed25519 Receipt the UTF-8 bytes of key.key_id; for an ML-DSA Receipt "
            "the raw COSE Key Thumbprint of its key (the ml_dsa rule)",
            "cwt_claims": f"{HDR_CWT_CLAIMS}: {{{_CWT_ISS}: iss, {_CWT_SUB}: sub, {_CWT_IAT}: iat}} (RFC 9943 "
            "Section 6); iss is key.receipt_issuer, sub is the statement's own CWT sub or else its "
            "entry_hash, iat is this service's clock at registration",
            "optional": f"{_COSE_GRADE_LABEL} (witness grade) and {_COSE_CONTINUITY_LABEL} (cll-continuity, "
            "[status, SHA-256 of the checkpoint's RFC 9052 Section 4.4 Sig_structure], status 0 for a log's "
            "first checkpoint and 1 for a continuity-checked one; never in crit; checkpoint-draft -04 Receipt "
            "Requirements; the label is a private-use placeholder) on COSE checkpoint registrations only",
            "receipts_without_kid": "receipts issued before capsule-anchor#104 (merged 2026-11-25) carry no "
            "kid and no iss or sub",
            "as_received": "verify over the receipt's protected header bytes exactly as received; never "
            "re-encode them from these labels",
        },
        "inclusion_proof": (
            f"unprotected header {_COSE_VDP_LABEL} (vdp), key {_COSE_VDP_INCLUSION_KEY}: an array holding one "
            "bstr-wrapped CBOR [tree_size, leaf_index, [audit path, 32-byte hashes]] (RFC 9942 Section 5.2); "
            "tree_size and leaf_index are unsigned integers and leaf_index < tree_size; recompute the root "
            "from the leaf with RFC 9162 Section 2.1.3.2"
        ),
        "signature": (
            "over the RFC 9052 Sig_structure [\"Signature1\", protected, h'', root]: root is the 32-byte RFC "
            "9162 Merkle tree hash recomputed from the inclusion proof; external_aad is empty"
        ),
        "unsigned": (
            "tree_size and leaf_index sit only in the unprotected inclusion proof, which the signature does "
            "not cover: the signature binds the root alone. To bind that root to its tree_size, check it "
            "against a signed tree head (signed_tree_heads)"
        ),
    }


def consistency_proof_rules(policy: str) -> dict:
    """This instance's consistency-proof policy on ``POST /checkpoints``, as
    published by ``GET /transparency/registration-policy`` (capsule-anchor#85).
    Mirrors ``AnchorerService._consistency_proof_policy_applies``; the shape is
    the same under every policy value. The trigger is the continuity tip this
    witness holds for the ``log_id`` (``_bound_tip``), however it got there."""
    return {
        "policy": policy,
        "applies_to": ["cll_checkpoint_cose"],
        "after": "witness_holds_continuity_tip_for_log_id",
        "exempt": ["foreign_accumulator", "json_wire"],
        "refusal": {
            "when_policy": CONSISTENCY_PROOF_POLICY_ENFORCE,
            "status": 409,
            "code": ConsistencyProofRequiredError.code,
        },
    }


def sth_rules() -> dict:
    """How a verifier checks this service's signed tree heads, as published by
    ``GET /transparency/registration-policy`` (capsule-anchor#124). Mirrors
    ``sth_payload``."""
    return {
        "latest": "GET /anchor/sth",
        "consistency": "GET /anchor/consistency-proof?old_size=M&new_size=N (RFC 9162 Section 2.1.4)",
        "root_hash": "hex of the same RFC 9162 Merkle tree hash a receipt signs, at tree_size",
        "signature": (
            "signature.signature (hex) is Ed25519, by the receipt key, over the UTF-8 bytes of the "
            "JSON object {\"root_hash\", \"timestamp\", \"tree_size\"} with keys sorted and no "
            "whitespace (separators \",\" and \":\")"
        ),
        "timestamp_form": (
            "the signed bytes carry the timestamp ending in \"+00:00\" where the /anchor/sth JSON shows "
            "\"Z\"; the digits are the same, and signed_timestamp gives the signed string"
        ),
        "signing_input_example": (
            '{"root_hash":"cc032fb27a3c3023c8a21bad72228983aec352153a0dea9d727f9c3542a5aabd",'
            '"timestamp":"2026-11-28T06:52:16.304315+00:00","tree_size":56315}'
        ),
        "binding_a_receipt": (
            "verify a signed tree head first and keep its tree_size N and root_hash. For a receipt whose "
            "recomputed root is at tree_size M: if M = N the two roots must be equal; if M < N, fetch "
            "GET /anchor/consistency-proof?old_size=M&new_size=N and verify its proof (RFC 9162 Section "
            "2.1.4.2) from the receipt's root to the head's root_hash, your own two roots, not the response's "
            "first_root and second_root; if M > N, fetch a newer head"
        ),
    }


class SignedTreeHead(BaseModel):
    """Signed tree head over the CT log of transparency-log entries (not the
    RFC 6962 ``TreeHeadSignature`` structure; see docs/verify-sth.md).

    ``tree_size`` leaves hash (under RFC6962 domain separation) to ``root_hash``;
    ``signature`` is the authority's signature over ``sth_payload(...)``. A
    monitor stores successive STHs and demands a consistency proof between them.
    """

    tree_size: int
    root_hash: str
    timestamp: datetime
    signature: Signature

    @computed_field
    @property
    def signed_timestamp(self) -> str:
        """``timestamp`` as ``sth_payload`` signs it: the JSON shows it with "Z",
        the signed bytes end in "+00:00" (capsule-anchor#144)."""
        return self.timestamp.isoformat()


class InclusionProof(BaseModel):
    """RFC6962 inclusion proof: ``leaf_index`` is under an STH of ``tree_size``."""

    leaf_index: int
    tree_size: int
    leaf_hash: str
    audit_path: list[str]
    root_hash: str


class ConsistencyProof(BaseModel):
    """RFC6962 consistency proof between tree sizes ``first`` and ``second``."""

    first_size: int
    second_size: int
    first_root: str
    second_root: str
    proof: list[str]


#: Log entries read per query when the service syncs its cached tree. One page
#: of entries is in memory at a time (about 3 KiB each as models); the whole
#: log was, before capsule-anchor#132.
SYNC_PAGE_ROWS = 5000


class ReceiptAlgError(ValueError):
    """The requested Receipt algorithm conflicts with the rule: an ML-DSA-65 request on a
    CNSA 2.0 checkpoint (always ML-DSA-87), or an algorithm this witness does not issue."""


class ReceiptKeyUnavailableError(RuntimeError):
    """The Receipt algorithm the rule picks has no configured key. Never answered with an
    Ed25519 Receipt instead: a downgrade the caller did not ask for (capsule-anchor#201)."""


class EntryConflictError(RuntimeError):
    """``POST /entries`` for bytes whose entry hash a route that is not publicly resolvable already holds."""


class HeldCheckpointError(EntryConflictError):
    """``POST /entries`` for a checkpoint this witness holds from another statement of it."""


class ReceiptReissueError(Exception):
    """A stored Receipt does not match its tree, so it is not re-signed (capsule-anchor#191)."""


#: ``CAPSULE_ANCHOR_CHECKPOINT_CHECKS``: what this witness does with a COSE checkpoint that
#: the claim-level checks refuse, or whose claims are out of key order.
#:
#: * ``count`` (the default): register it as before; log and count, per ``log_id``, what
#:   ``refuse`` would do.
#: * ``refuse``: refuse it; one whose only fault is key order is registered without
#:   ``cll-continuity`` and does not move the log's state.
CHECKPOINT_CHECKS_COUNT = "count"
CHECKPOINT_CHECKS_REFUSE = "refuse"
CHECKPOINT_CHECKS_SETTINGS = (CHECKPOINT_CHECKS_COUNT, CHECKPOINT_CHECKS_REFUSE)

#: ``CAPSULE_ANCHOR_REGISTER_CHECKS`` takes the same two settings, for what
#: ``/transparency/register-statement`` does with a statement ``screen_statement`` refuses:
#: ``count`` (the default) registers it as before and counts it, ``refuse`` refuses it.

#: ``CAPSULE_ANCHOR_ENTRIES_CHECKS``, the same two settings: what ``POST /entries`` does with a
#: checkpoint that does not fit what the witness holds for its log.

#: The two things tallied per ``log_id``.
WOULD_REFUSE = "would-refuse"
WOULD_LOSE_CONTINUITY = "would-lose-continuity"
#: ``entries_checks``' own tally, apart from the claim-level checks'.
WOULD_REFUSE_HELD = "would-refuse-held"


class AnchorerService:
    """Countersign tenant roots and maintain a real CT transparency log.

    Satisfies the ``AnchorerService`` protocol. Reuses the attestation
    subsystem's authority key (one signing root for countersignatures, log
    hash-chain tree heads, AND CT signed tree heads).
    """

    def __init__(
        self,
        attestor: AttestorService | None = None,
        db_path: str | None = None,
        key_provider: KeyProvider | None = None,
        store=None,
        consistency_proof_policy: str = DEFAULT_CONSISTENCY_PROOF_POLICY,
        payload_policy: EmbeddedPayloadPolicy | None = None,
        receipt_issuer: str | None = None,
        mldsa_receipt_keys: dict | None = None,
        checkpoint_checks: str = CHECKPOINT_CHECKS_COUNT,
        register_checks: str = CHECKPOINT_CHECKS_COUNT,
        entries_checks: str = CHECKPOINT_CHECKS_COUNT,
        entries_continuity: bool = False,
    ) -> None:
        if checkpoint_checks not in CHECKPOINT_CHECKS_SETTINGS:
            raise ValueError(
                f"checkpoint_checks must be one of {CHECKPOINT_CHECKS_SETTINGS}, got {checkpoint_checks!r}"
            )
        self.checkpoint_checks = checkpoint_checks
        if register_checks not in CHECKPOINT_CHECKS_SETTINGS:
            raise ValueError(
                f"register_checks must be one of {CHECKPOINT_CHECKS_SETTINGS}, got {register_checks!r}"
            )
        self.register_checks = register_checks
        if entries_checks not in CHECKPOINT_CHECKS_SETTINGS:
            raise ValueError(
                f"entries_checks must be one of {CHECKPOINT_CHECKS_SETTINGS}, got {entries_checks!r}"
            )
        self.entries_checks = entries_checks
        #: ``CAPSULE_ANCHOR_ENTRIES_CONTINUITY``: ``POST /entries`` checks a checkpoint's
        #: continuity as ``POST /checkpoints`` does and its Receipt says so (#211).
        self.entries_continuity = entries_continuity
        #: ``count`` only: ``screen_statement`` code -> count. In-process; keyed on the code
        #: alone, since the statement's own names are not verified.
        self.register_checks_tally: dict[str, int] = {}
        #: ``count`` only: ``(log_id, WOULD_REFUSE | WOULD_LOSE_CONTINUITY) -> count``. In-process;
        #: the matching WARNING log line is what to count across instances and restarts.
        self.checkpoint_checks_tally: dict[tuple[str, str], int] = {}
        #: Optional ML-DSA Receipt keys by COSE alg (-49, -50); see ``signing_key``.
        self._mldsa_keys = dict(mldsa_receipt_keys or {})
        #: The CWT ``iss`` every Receipt carries (RFC 9943 §6): the app passes
        #: ``did:web:<CAPSULE_ANCHOR_PUBLIC_HOST>``, the identity it publishes
        #: at ``/.well-known/did.json``. A service built without one (tests,
        #: embedding) names its issuer by the authority key's ``key_id``, the
        #: one identity it has, rather than claiming a host it may not be.
        self._receipt_issuer = receipt_issuer
        #: What a registered statement's embedded payload is kept as (see
        #: ``payload_policy``): by default a statement made over a hash keeps its
        #: digest and any other embedded payload is stored detached (its SHA-256).
        self.payload_policy = payload_policy or EmbeddedPayloadPolicy()
        if consistency_proof_policy not in CONSISTENCY_PROOF_POLICIES:
            raise ValueError(
                f"consistency_proof_policy must be one of {CONSISTENCY_PROOF_POLICIES}, "
                f"got {consistency_proof_policy!r}"
            )
        self.consistency_proof_policy = consistency_proof_policy
        #: ``warn`` mode only: per-``log_id`` count of proof-less checkpoints
        #: this witness accepted but ``enforce`` would have refused. In-process
        #: (resets on restart); the matching WARNING log line is the durable
        #: signal to count across instances.
        self.consistency_proof_would_refuse: dict[str, int] = {}
        # If a key_provider is given (and no explicit attestor), build the
        # attestor against the custody seam; otherwise the in-process key.
        if attestor is not None:
            self._attestor = attestor
        else:
            self._attestor = AttestorService(key_provider=key_provider)
        self._crypto: CryptoCore = self._attestor.crypto
        self._lock = threading.RLock()
        #: The count tallies only: counting never waits for a writer.
        self._tally_lock = threading.Lock()

        # Append-only public log store, in priority order:
        #   1. ``store`` injected directly (PostgresLogStore from the app factory
        #      when CAPSULE_ANCHOR_DATABASE_URL is set) → use it verbatim.
        #   2. ``db_path`` → durable SQLite file (local dev / testing).
        #   3. neither → InMemoryLogStore (local/CI default).
        self._db_path = db_path
        if store is not None:
            self._store = store
        elif db_path is None:
            self._store = InMemoryLogStore()
        else:
            self._store = SqliteLogStore(db_path)

        # capsule-anchor#109: this process's copy of the log's CT leaves and
        # its last entry, read incrementally (_sync_log) instead of reading
        # the whole log on every registration. Guarded by self._lock.
        self._tree = CachedTree()
        self._last_entry: TransparencyLogEntry | None = None

    # --- AnchorerService protocol ------------------------------------------
    def anchor(
        self,
        tenant_id: str,
        root_hash: str,
        seq_range: tuple[int, int],
        *,
        capsule_id: str | None = None,
    ) -> AnchorReceipt:
        """Countersign ``root_hash`` and append it to the transparency log."""
        attested_at = _now()
        seq_range = (int(seq_range[0]), int(seq_range[1]))

        # 1. Countersign with the authority key.
        cs_payload = countersign_payload(tenant_id, root_hash, seq_range, attested_at)
        countersignature = self._attestor.attest(cs_payload)

        countersigned = CountersignedRoot(
            tenant_id=tenant_id,
            root_hash=root_hash,
            seq_range=seq_range,
            attested_at=attested_at,
            countersignature=countersignature,
        )

        with self._writer_section():
            # 2. Append to the append-only log under the lock so the chain and
            #    log_index assignment are atomic.
            entry = self._append_log(_LOG_KIND_ROOT, cs_payload, attested_at)
            self._store.put_root(countersigned)
            # Phase 3: bind log entry to a capsule_id when supplied, so the
            # verify CLI can ask "where was capsule <id> anchored?".
            if capsule_id is not None:
                self._store.put_capsule_id(entry.log_index, capsule_id)

        # 3. Optional RFC3161 TSA signature over the root hash (Phase 3.5).
        #    Opt-in via CAPSULE_ANCHOR_TSA_ENABLED=1; default OFF. Any failure
        #    is logged-but-tolerated — TSA outages must not block anchoring.
        tsa_signature: bytes | None = None
        tsa_token_b64: str | None = None
        if tsa_enabled():
            try:
                tsa_signature = timestamp_root_hash(root_hash)
                import base64 as _b64
                tsa_token_b64 = _b64.b64encode(tsa_signature).decode("ascii")
            except TsaError:
                # Soft-fail: the AS countersignature is the primary proof.
                tsa_signature = None
                tsa_token_b64 = None

        # 4. Build the receipt.
        return AnchorReceipt(
            root_hash=root_hash,
            tenant_id=tenant_id,
            anchored_at=attested_at,
            location=f"{_LOG_LOCATION_PREFIX}{entry.log_index}",
            log_index=entry.log_index,
            countersignature=countersignature,
            proof={
                "kind": _LOG_KIND_ROOT,
                "payload_hash": entry.payload_hash,
                "prev_log_hash": entry.prev_log_hash,
                "seq_from": seq_range[0],
                "seq_to": seq_range[1],
            },
            tsa_signature=tsa_signature,
            tsa_token_b64=tsa_token_b64,
        )

    def get_countersigned_root(
        self, tenant_id: str, root_hash: str
    ) -> CountersignedRoot | None:
        with self._lock:
            return self._store.get_root(tenant_id, root_hash)

    def transparency_log(
        self, after_index: int = 0, limit: int | None = None
    ) -> list[TransparencyLogEntry]:
        """Return log entries with ``log_index >= after_index`` in index
        order, at most ``limit`` of them (monitor feed)."""
        with self._lock:
            return self._store.entries_after(after_index, limit=limit)

    def transparency_log_for_capsule(
        self, capsule_id: str, after_index: int = 0, limit: int | None = None
    ) -> list[TransparencyLogEntry]:
        """Return log entries bound to ``capsule_id`` with ``log_index >=
        after_index`` in index order, at most ``limit`` of them (Phase 3
        verify-CLI feed)."""
        with self._lock:
            return self._store.entries_for_capsule(capsule_id, after_index, limit)

    def get_capsule_id(self, log_index: int) -> str | None:
        """Look up the capsule_id (if any) bound to ``log_index``."""
        with self._lock:
            return self._store.get_capsule_id(log_index)

    # --- append-only log internals -----------------------------------------
    @contextlib.contextmanager
    def _writer_section(self) -> collections.abc.Iterator[None]:
        """The service lock, then the store's cross-instance writer lock,
        under one deadline (``WRITER_LOCK_TIMEOUT_S``): a request queued
        behind this instance's own writers does not then wait the full
        timeout again for the database lock. Raises ``WriterBusy`` (429)
        when the deadline passes (capsule-anchor#109)."""
        deadline = time.monotonic() + WRITER_LOCK_TIMEOUT_S
        if not self._lock.acquire(timeout=WRITER_LOCK_TIMEOUT_S):
            raise WriterBusy("this instance's writers are queued past the deadline")
        size, last = self._tree.size, self._last_entry
        try:
            with self._store.writer_lock(timeout_s=max(0.001, deadline - time.monotonic())):
                yield
        except BaseException:
            # The section did not complete: on Postgres its writes were rolled
            # back, so the cached tree must not keep an entry it appended.
            # (If a commit did land after all, _sync_log reads it back.)
            self._tree.truncate(size)
            self._last_entry = last
            raise
        finally:
            self._lock.release()

    def _sync_log(self) -> None:
        """Bring the cached tree up to the stored log: read only the entries
        after the ones already cached. The log is append-only and never
        pruned, so nothing cached ever changes. Caller holds ``self._lock``.

        Read in pages of ``SYNC_PAGE_ROWS``, each dropped once its leaves are
        kept, so a new instance's first read of the whole log holds one page
        of entries in memory, not the log (capsule-anchor#132)."""
        while True:
            page = self._store.entries_after(self._tree.size, limit=SYNC_PAGE_ROWS)
            for entry in page:
                if entry.log_index != self._tree.size:
                    raise RuntimeError(
                        f"log entry {entry.log_index} read where {self._tree.size} was expected"
                    )
                self._tree.append(ct_leaf_hash(entry))
                self._last_entry = entry
            if len(page) < SYNC_PAGE_ROWS:
                return
            # Drop this page before reading the next, or both are in memory
            # while the next one is built.
            del page

    def log_size(self) -> int:
        """The number of log entries, read incrementally (not ``COUNT(*)``)."""
        with self._lock:
            self._sync_log()
            return self._tree.size

    def _append_log(
        self, kind: str, signed_payload: bytes, logged_at: datetime
    ) -> TransparencyLogEntry:
        """Append one entry, chaining its tree head to the prior head.

        Caller holds ``self._lock`` and ``self._store.writer_lock()``, so no
        other instance appends between the sync and the insert. If the index
        is taken anyway (an instance without the writer lock, during a
        rollout), the request is refused with ``WriterBusy`` (429), never a
        500 -- unless the row there is identical to this entry
        (capsule-anchor#109).
        """
        self._sync_log()
        log_index = self._tree.size
        payload_hash = self._crypto.sha256(signed_payload)
        prev_log_hash = (
            self._entry_head_hash(self._last_entry) if self._last_entry is not None else None
        )

        log_signature = self._attestor.attest(
            tree_head_payload(log_index, payload_hash, prev_log_hash)
        )
        entry = TransparencyLogEntry(
            log_index=log_index,
            logged_at=logged_at,
            kind=kind,
            payload_hash=payload_hash,
            log_signature=log_signature,
            prev_log_hash=prev_log_hash,
        )
        try:
            self._store.append_entry(entry)
        except LogIndexTaken:
            stored = self._store.get_entry(log_index)
            if stored is None or (
                stored.payload_hash,
                stored.prev_log_hash,
                stored.log_signature,
            ) != (entry.payload_hash, entry.prev_log_hash, entry.log_signature):
                raise WriterBusy(f"log index {log_index} was taken by another writer") from None
        self._tree.append(ct_leaf_hash(entry))
        self._last_entry = entry
        return entry

    def _entry_head_hash(self, entry: TransparencyLogEntry) -> str:
        """The tree-head hash for ``entry`` (folds leaf into prior head)."""
        return self._crypto.sha256(
            tree_head_payload(entry.log_index, entry.payload_hash, entry.prev_log_hash)
        )

    # --- audit / verification helpers (hash chain) -------------------------
    def verify_log(self, entries: list[TransparencyLogEntry] | None = None) -> bool:
        """Verify the append-only chain integrity of the (or a) log slice.

        Checks, for every entry: indices are contiguous from 0, each
        ``prev_log_hash`` equals the recomputed prior tree head, and each
        ``log_signature`` verifies under the authority key. Any tamper with a
        past ``payload_hash`` or ``prev_log_hash`` breaks this -- the property
        an external monitor relies on (trust-model doc, DigiNotar mitigation).
        """
        log = entries if entries is not None else self.transparency_log()
        prev_head: str | None = None
        for i, entry in enumerate(log):
            if entry.log_index != i:
                return False
            if entry.prev_log_hash != prev_head:
                return False
            head_payload = tree_head_payload(
                entry.log_index, entry.payload_hash, entry.prev_log_hash
            )
            if not self._attestor.verify(head_payload, entry.log_signature):
                return False
            prev_head = self._crypto.sha256(head_payload)
        return True

    def verify_countersignature(self, countersigned: CountersignedRoot) -> bool:
        """Verify a ``CountersignedRoot`` against the authority public key."""
        payload = countersign_payload(
            countersigned.tenant_id,
            countersigned.root_hash,
            tuple(countersigned.seq_range),
            countersigned.attested_at,
        )
        return self._attestor.verify(payload, countersigned.countersignature)

    # --- RFC6962 CT log: signed tree head ----------------------------------
    def _ct_leaves(self, entries: list[TransparencyLogEntry] | None = None) -> list[str]:
        """RFC6962 leaf hashes for the current log (from the cached tree), or
        for a supplied slice. Caller holds ``self._lock`` when ``entries`` is
        None."""
        if entries is not None:
            return [ct_leaf_hash(e) for e in entries]
        self._sync_log()
        return self._tree.leaves_hex(self._tree.size)

    def ct_root(self, tree_size: int | None = None) -> str:
        """RFC6962 Merkle Tree Hash of the first ``tree_size`` log leaves."""
        with self._lock:
            self._sync_log()
            if tree_size is None:
                tree_size = self._tree.size
            return self._tree.root(tree_size)

    def _sign_and_persist_sth(self) -> SignedTreeHead:
        """Sign the current STH and persist it to the store.

        Caller must hold ``self._lock`` (it is an RLock so re-entrant calls are safe).
        Persisting the STH means a restart returns the last-known head from the DB
        rather than an empty/stale value, and GET /anchor/sth is stable across calls
        within the same tree state instead of producing a fresh timestamp each time.
        """
        # Size and root from one synced snapshot, never a separate COUNT(*):
        # another instance may append in between (capsule-anchor#109).
        self._sync_log()
        tree_size = self._tree.size
        root_hash = self._tree.root(tree_size)
        timestamp = _now()
        signature = self._attestor.attest(sth_payload(tree_size, root_hash, timestamp))
        sth = SignedTreeHead(
            tree_size=tree_size,
            root_hash=root_hash,
            timestamp=timestamp,
            signature=signature,
        )
        self._store.put_sth(sth.model_dump_json(), tree_size=tree_size, timestamp=timestamp)
        return sth

    def get_sth(self) -> SignedTreeHead:
        """Return the latest persisted Signed Tree Head (RFC6962).

        Returns the stored STH when it is current (tree_size matches the log).
        Re-signs and persists a new STH when the log has grown since the last
        signing — ensuring the head ALWAYS reflects the full log on read.

        A monitor pins this STH, fetches new entries, then demands a
        consistency proof to a later STH — so the authority cannot rewrite or
        fork history without detection.
        """
        with self._lock:
            stored_json = self._store.get_latest_sth()
            if stored_json is not None:
                stored = SignedTreeHead.model_validate_json(stored_json)
                self._sync_log()
                if stored.tree_size >= self._tree.size:
                    return stored
            return self._sign_and_persist_sth()

    def get_sth_at(self, tree_size: int) -> SignedTreeHead | None:
        """Return the indefinitely-retained historical STH signed at exactly
        ``tree_size``, or ``None`` if this witness never signed one there.

        Unlike ``get_sth()``, this never recomputes from the current log --
        it is a pure lookup into the root history (see ``store.py``'s module
        docstring), which survives ``CAPSULE_ANCHOR_ENTRY_RETENTION`` aging
        out the underlying entries. A relying party who already holds a
        receipt for an entry at this tree_size uses this to confirm the
        receipt's embedded root was one this witness actually signed and
        published -- not merely internally self-consistent (see
        ``verify_inclusion``, which checks self-consistency alone).
        """
        with self._lock:
            stored_json = self._store.get_sth_at(tree_size)
        return None if stored_json is None else SignedTreeHead.model_validate_json(stored_json)

    def refresh_sth(self) -> SignedTreeHead:
        """Force-sign a fresh STH and persist it.

        Called by the background periodic refresh task so the STH advances
        even during idle periods when no new entries are being registered.
        A monitor can detect a log that went dark by comparing the STH
        timestamp to the Maximum Merge Delay threshold.
        """
        with self._lock:
            return self._sign_and_persist_sth()

    @staticmethod
    def is_sth_stale(
        sth: SignedTreeHead,
        current_log_size: int,
        *,
        max_age_seconds: float = 86400.0,
    ) -> bool:
        """Return True when ``sth`` is detectably stale.

        A head is stale when:
        * its tree_size is smaller than the current log (entries were appended
          after the last signing and the head has not yet caught up), OR
        * its timestamp is older than ``max_age_seconds`` (the MMD has elapsed
          without a fresh signing, indicating the log may have gone dark).

        Both directions are meaningful: tree_size staleness catches the defect
        class (head not advancing with the log); timestamp staleness catches a
        transparency service that stops publishing without removing entries.
        """
        if sth.tree_size < current_log_size:
            return True
        age = (datetime.now(UTC) - sth.timestamp).total_seconds()
        return age > max_age_seconds

    def verify_sth(self, sth: SignedTreeHead) -> bool:
        """Verify an STH signature against the authority public key."""
        return self._attestor.verify(
            sth_payload(sth.tree_size, sth.root_hash, sth.timestamp), sth.signature
        )

    # --- RFC6962 CT log: inclusion proof -----------------------------------
    def inclusion_proof_ct(
        self, leaf_index: int, tree_size: int | None = None
    ) -> InclusionProof:
        """Build an RFC6962 inclusion proof for log entry ``leaf_index``.

        Proves the entry is under the CT root of a tree of ``tree_size`` log
        entries (default: the whole log). Distinct from ``inclusion_proof`` over
        TENANT ledger leaves.
        """
        with self._lock:
            self._sync_log()
            if tree_size is None:
                tree_size = self._tree.size
            if not (0 <= leaf_index < tree_size <= self._tree.size):
                raise IndexError("leaf_index / tree_size out of range")
            return InclusionProof(
                leaf_index=leaf_index,
                tree_size=tree_size,
                leaf_hash=self._tree.leaf(leaf_index),
                audit_path=self._tree.audit_path(leaf_index, tree_size),
                root_hash=self._tree.root(tree_size),
            )

    def verify_inclusion(
        self,
        proof: MerkleProof | InclusionProof,
        anchored_root_hash: str | None = None,
    ) -> bool:
        """Verify an inclusion proof. Polymorphic over proof type.

        * ``MerkleProof`` (TENANT ledger, engine-compatible Merkle semantics) -- the original
          behaviour, preserved: verify the proof and, if ``anchored_root_hash``
          is given, bind it to that exact anchored root.
        * ``InclusionProof`` (RFC6962 CT LOG) -- monitor-side: recompute the CT
          root from leaf + audit path; if ``anchored_root_hash`` is given, bind
          to that STH root (rejecting a valid proof under a *different* tree).
        """
        if isinstance(proof, InclusionProof):
            ok = ct.verify_inclusion_path(
                proof.leaf_hash,
                proof.leaf_index,
                proof.tree_size,
                proof.audit_path,
                proof.root_hash,
            )
            if not ok:
                return False
            return not (anchored_root_hash is not None and proof.root_hash != anchored_root_hash)
        # Tenant-ledger MerkleProof (original surface).
        return self.verify_inclusion_ledger(proof, anchored_root_hash)

    # --- RFC6962 CT log: consistency proof ---------------------------------
    def consistency_proof(self, old_size: int, new_size: int) -> ConsistencyProof:
        """Build an RFC6962 consistency proof between two tree sizes.

        Proves the size-``new_size`` log is an append-only superset of the
        size-``old_size`` log -- the core anti-fork / anti-backdate guarantee.
        """
        with self._lock:
            # From the cached tree's kept subtree hashes, not a copy of every
            # leaf: O(log N) per proof once the memo is warm (capsule-anchor#132).
            self._sync_log()
            if not (0 <= old_size <= new_size <= self._tree.size):
                raise ValueError("require 0 <= old_size <= new_size <= log size")
            first_root = self._tree.root(old_size)
            second_root = self._tree.root(new_size)
            if old_size == 0 or old_size == new_size:
                proof: list[str] = []
            else:
                proof = self._tree.consistency_proof(old_size, new_size)
            return ConsistencyProof(
                first_size=old_size,
                second_size=new_size,
                first_root=first_root,
                second_root=second_root,
                proof=proof,
            )

    @staticmethod
    def verify_consistency(proof: ConsistencyProof) -> bool:
        """Monitor-side: verify an RFC6962 consistency proof.

        Confirms ``first_root`` (size ``first_size``) is a verifiable prefix of
        ``second_root`` (size ``second_size``). A forked / tampered log fails.
        """
        return ct.verify_consistency_proof(
            proof.first_size,
            proof.second_size,
            proof.first_root,
            proof.second_root,
            proof.proof,
        )

    # --- SCITT: register Signed Statement, issue COSE Receipt --------------
    def register_signed_statement(
        self, statement_bytes: bytes
    ) -> tuple[bytes, str, int, int]:
        """SCITT registration: append a Signed Statement, return a COSE Receipt.

        Thin wrapper over ``register_signed_statement_full`` preserving the
        original 4-tuple return shape for existing callers. Use
        ``register_signed_statement_full`` for the entry-hash scheme and
        checkpoint-witness metadata.

        Returns ``(receipt_bytes, entry_hash_hex, leaf_index, tree_size)``.
        Raises ``ValueError`` if ``statement_bytes`` exceeds ``MAX_STATEMENT_BYTES``,
        ``CheckpointPayloadError`` if the statement self-declares a malformed
        checkpoint, ``RollbackError`` if it's a checkpoint inconsistent with the
        log's last witnessed checkpoint for its ``log_id``.
        """
        result = self.register_signed_statement_full(statement_bytes)
        return result.receipt, result.entry_hash, result.leaf_index, result.tree_size

    def register_signed_statement_full(
        self,
        statement_bytes: bytes,
        *,
        grade: str | None = None,
        checkpoint_continuity: dict | None = None,
        cache_key: str | None = None,
        signed_again: bool = False,
        receipt_alg: int | None = None,
        screen: tuple[tuple[str, str] | None, dict | None] = (None, None),
    ) -> StatementRegistration:
        """SCITT registration with full metadata (entry-hash scheme, checkpoint witness).

        ``grade`` (this witness's qualitative grade for the submission, or
        ``None``) is signed into the returned receipt's protected header
        alongside ``iat`` (this witness's own clock at registration, always
        signed) -- see ``build_cose_receipt``. Only ``witness_checkpoint``
        passes a non-``None`` grade today; every other caller (plain
        statement/digest registration) has none to give.

        The argument is a SCITT Signed Statement = a COSE_Sign1 (CBOR) blob; we
        treat it as opaque bytes for anchoring purposes -- the CT-log ENTRY hash
        is (by default) the malleability-immune Sig_structure digest (see
        ``compute_entry_hash``), or the legacy full-envelope digest when the
        bytes aren't a parseable COSE_Sign1. We append that entry hash to the
        SAME RFC6962 CT log (``ct.py`` adds the ``0x00`` leaf prefix; see
        ``ct_leaf_payload`` for the SCITT leaf-preimage exception) and return a
        COSE Receipt (COSE_Sign1, tag 18) carrying an inclusion proof to the
        current CT root, signed by the authority Ed25519 key.

        Idempotent: a second submission of the same signing act (including a
        signature-malleated twin, or bytes registered before the entry_hash
        migration under the legacy scheme -- the dual-lookup window) returns
        the cached ORIGINAL receipt without appending a duplicate log entry.
        Because idempotency is keyed on this exact digest (a function of every
        one of a checkpoint's 9 signing-body fields), a genuinely NEW
        ``checkpoint_continuity`` submission can NEVER cache-hit against an
        earlier DIFFERENT checkpoint for the same ``log_id`` -- so the
        continuity check below only ever runs against a truly new position,
        never spuriously re-evaluated on a resubmission.

        A statement that self-declares ``artifact_type: mmr-checkpoint`` in its
        payload additionally runs the checkpoint witness check BEFORE being
        appended: it takes only a log's first checkpoint, and one for a
        ``log_id`` this witness already holds raises ``RollbackError`` and is
        never co-signed. Any other type registers exactly as before.

        ``checkpoint_continuity`` (only ``witness_checkpoint`` passes this):
        the ALREADY-PARSED ``POST /checkpoints`` checkpoint dict (see
        ``checkpoint_cose.parse_and_verify_checkpoint_cose`` /
        ``checkpoint_json.parse_and_verify_checkpoint_json``) -- separate from
        ``checkpoint_fields`` above (the LEGACY ``mmr-checkpoint`` payload
        path's own, differently-shaped dict; the two never coincide, since
        ``witness_checkpoint`` always dispatches a bare digest, which never
        decodes as a COSE_Sign1). When given, runs
        ``_check_checkpoint_continuity`` (stage 2, two-check continuity gate)
        INSIDE the same lock as the cache-check + append, exactly mirroring
        how ``_check_checkpoint_consistency`` gates the legacy path above --
        raises ``ContinuityMismatchError`` (a ``RollbackError``) on either
        check failing, never co-signed.

        ``cache_key`` / ``signed_again`` (only ``witness_checkpoint`` passes
        them, for a COSE checkpoint the service already registered under the
        same 9-field digest): ``cache_key`` replaces ``entry_hash`` as the
        ``submitted_statements`` key, so this registration gets its own Receipt
        and its own CT leaf (the leaf preimage is unchanged); ``signed_again``
        withholds ``cll-continuity`` (CLL -04: a copy signed again never
        carries it).

        ``receipt_alg`` (capsule-anchor#201): ``None`` for the default Ed25519 (-19) Receipt,
        or -49 to opt in to ML-DSA-65. A CNSA 2.0 checkpoint is always signed under ML-DSA-87
        (-50) and refuses any other explicit choice (``ReceiptAlgError``). A chosen ML-DSA
        algorithm with no configured key raises ``ReceiptKeyUnavailableError``, never an
        Ed25519 Receipt in its place. An opt-in on a statement already registered returns a
        new ML-DSA Receipt over the same leaf (stored beside the first, which stays readable);
        asking again returns those stored bytes.
        """
        want_alg = self._resolve_receipt_alg(receipt_alg, checkpoint_continuity)
        if len(statement_bytes) > MAX_STATEMENT_BYTES:
            raise ValueError(
                f"statement too large: {len(statement_bytes)} bytes "
                f"(max {MAX_STATEMENT_BYTES})"
            )
        preimage_bytes, scheme = _entry_hash_preimage(statement_bytes)
        entry_hash = hashlib.sha256(preimage_bytes).hexdigest()
        legacy_hash = (
            entry_hash if scheme == ENTRY_HASH_SCHEME_LEGACY else _legacy_entry_hash(statement_bytes)
        )

        # Best-effort peek at the CWT `subject` claim (RFC 9597) and the raw
        # payload digest, independent of entry-hash scheme -- ANY well-formed
        # COSE_Sign1 with an embedded payload can carry a subject, checkpoint
        # or not (mesh-adjudication-witness-registration: discovery
        # mechanism 2, "register an adjudication with subject = the judged
        # node's key"). Never raises: an unparseable or subject-less
        # statement just registers exactly as before, unindexed.
        decoded = _decode_cose_sign1(statement_bytes)
        subject: str | None = None
        payload_digest: str | None = None
        payload_form: str | None = None
        checkpoint_fields: dict | None = None
        if decoded is not None:
            protected_bstr, _unprotected, payload, _signature = decoded
            try:
                protected = cbor2.loads(protected_bstr) if protected_bstr else {}
            except Exception:  # noqa: BLE001 - untrusted input, never crash registration
                protected = {}
            if isinstance(protected, dict):
                subject = _peek_unauthenticated_subject(protected)
            # What the subject index keeps of the payload: the payload itself
            # when the statement was made over a hash, otherwise (by default)
            # only its SHA-256 -- see payload_policy. The receipt is unaffected:
            # entry_hash above already covers the payload.
            payload_digest, payload_form = stored_payload(
                protected if isinstance(protected, dict) else {}, payload, self.payload_policy
            )
            if scheme == ENTRY_HASH_SCHEME_SIG_STRUCTURE:
                checkpoint_fields = parse_checkpoint_payload(payload)  # may raise CheckpointPayloadError

        # The writer lock makes this section one-at-a-time across instances
        # too (capsule-anchor#109): the dedup check, the checkpoint key and
        # continuity checks, the append, the receipt, the tree head and the
        # tip update all see the state the previous writer left.
        with self._writer_section():
            # The registration clock is read after the lock is held, so a
            # registration made after another writer's is never stamped
            # earlier than it (CLL -04: `iat` is the time of registration).
            logged_at = _now()
            if checkpoint_continuity is not None:
                self._check_log_key(checkpoint_continuity)
            # Atomic dedup + append. The get_statement check MUST be inside the
            # same lock as the append: otherwise two concurrent submissions of
            # the same NEW statement both see "not present" and both append,
            # landing ONE statement at TWO CT leaves (observed in the wild:
            # a doubly-submitted capsule occupied leaves 180 AND 181). Holding
            # the lock across check → append → persist makes registration
            # exactly-once per entry_hash.
            store_key = cache_key or entry_hash
            cached = self._store.get_statement(store_key)
            cache_scheme = scheme
            if cached is None and cache_key is None and entry_hash != legacy_hash:
                # Dual-lookup window: bytes registered BEFORE the entry_hash
                # migration are keyed under the legacy (full-envelope) scheme.
                # A row POST /entries wrote is the exact-bytes entry of a different registration
                # (capsule-anchor#207): it never answers this route.
                if self._store.get_statement_origin(legacy_hash) != ORIGIN_ENTRY:
                    cached = self._store.get_statement(legacy_hash)
                cache_scheme = ENTRY_HASH_SCHEME_LEGACY
            if cached is not None:
                receipt_bytes, leaf_index, tree_size = cached
                returned_hash = legacy_hash if cache_scheme == ENTRY_HASH_SCHEME_LEGACY else entry_hash
                receipt_bytes = self._receipt_in_alg(
                    legacy_hash if cache_scheme == ENTRY_HASH_SCHEME_LEGACY else store_key,
                    returned_hash, receipt_bytes, leaf_index, tree_size, want_alg,
                )
                witness_info = None
                if checkpoint_fields is not None:
                    witness_info = {**checkpoint_fields, "status": "already-registered"}
                # Resubmission of an ALREADY-registered checkpoint: the
                # continuity grade it originally earned is already on the
                # read-surface record (written by
                # AnchorerService._record_checkpoint_read_surface the first
                # time this exact checkpoint was accepted) -- read it back
                # rather than recomputing, since this witness's chain-tip
                # state may have ALREADY ADVANCED PAST this position (a
                # newer checkpoint for the same log_id accepted since), which
                # would make a fresh check(a) fail for a perfectly legitimate
                # resubmission of an OLDER, already-accepted checkpoint.
                cached_continuity_grade: str | None = None
                if checkpoint_continuity is not None:
                    stored = self._store.get_checkpoint_record(
                        checkpoint_continuity["log_id"], checkpoint_continuity["mmr_size"]
                    )
                    if (
                        stored is not None
                        and stored["entry_hash"] == returned_hash
                        and stored.get("continuity_grade") is not None
                        and cache_key is None
                    ):
                        # This signing act's completed acceptance.
                        cached_continuity_grade = stored["continuity_grade"]
                    else:
                        # The digest has a receipt, but no completed
                        # acceptance of this signing act is recorded: it was
                        # registered on /register, or an earlier acceptance
                        # stored the receipt and failed before its tip (a
                        # v0.1.4 store committed each write on its own). If
                        # it is ahead of the tip, check it as a new checkpoint
                        # and move the tip, so its receipt is never answered
                        # while the tip stays behind it (capsule-anchor#120);
                        # one that does not extend the tip is refused. A log's
                        # first checkpoint binds the log to its key here
                        # (capsule-anchor#110). One at or behind the tip is an
                        # older position: it keeps its receipt, moves nothing.
                        tip = self._bound_tip(checkpoint_continuity)
                        if tip is None or tip["mmr_size"] < checkpoint_continuity["mmr_size"]:
                            checked = self._check_checkpoint_continuity(checkpoint_continuity)
                            self._advance_tip(checkpoint_continuity, checked)
                            # The answer is the stored receipt, not re-signed,
                            # so it claims only what that receipt proves: a
                            # witnessed grade only when the receipt carries
                            # the signed continuity assertion for exactly
                            # this checkpoint (a JSON-form checkpoint never
                            # has one to carry).
                            sig_digest = checkpoint_continuity.get("sig_digest")
                            if (
                                checked == CONTINUITY_GRADE_WITNESSED
                                and sig_digest is not None
                                and not _receipt_asserts_continuity(receipt_bytes, sig_digest)
                            ):
                                pass
                            else:
                                cached_continuity_grade = checked
                return StatementRegistration(
                    receipt=receipt_bytes,
                    entry_hash=returned_hash,
                    leaf_index=leaf_index,
                    tree_size=tree_size,
                    entry_hash_scheme=cache_scheme,
                    checkpoint_witness=witness_info,
                    subject=subject,
                    continuity_grade=cached_continuity_grade,
                    receipt_grade=_receipt_grade(receipt_bytes),
                )

            # After the lookup: a statement already registered keeps its Receipt.
            would_refuse = self._apply_register_checks(*screen)

            # Not cached: a genuinely new signing act. If it's a checkpoint,
            # validate it against the log's last witnessed state BEFORE any
            # append/countersignature -- never co-sign a rollback or fork.
            # The length bounds and the NUL refusals come after the lookup, so a
            # statement accepted before them still gets its receipt, and before
            # any write. Postgres text holds no NUL.
            if checkpoint_continuity is None and subject is not None and _has_nul(subject):
                raise SubjectRefusedError("CWT sub must not contain U+0000 (NUL)")
            if checkpoint_fields is not None:
                for name in ("log_id", "key_id", "timestamp"):
                    if _has_nul(checkpoint_fields[name]):
                        raise CheckpointPayloadError(f"{name} must not contain U+0000 (NUL)")
            if (
                checkpoint_continuity is None
                and subject is not None
                and len(subject.encode("utf-8")) > MAX_STATEMENT_SUB_BYTES
            ):
                raise SubjectRefusedError(
                    f"CWT subject is longer than {MAX_STATEMENT_SUB_BYTES} bytes of UTF-8"
                )
            if (
                checkpoint_fields is not None
                and len(checkpoint_fields["log_id"].encode("utf-8")) > MAX_LOG_KEY_BYTES
            ):
                raise CheckpointPayloadError(
                    f"log_id is longer than {MAX_LOG_KEY_BYTES} bytes of UTF-8"
                )
            witness_status: str | None = None
            if checkpoint_fields is not None:
                witness_status = self._check_checkpoint_consistency(checkpoint_fields)

            # Stage-2 continuity gate for POST /checkpoints -- see
            # _check_checkpoint_continuity's docstring. Raises
            # ContinuityMismatchError (never co-signed) on either check
            # failing; runs BEFORE any append, same discipline as the
            # legacy path just above.
            continuity_grade: str | None = None
            if checkpoint_continuity is not None:
                if signed_again:
                    # CLL -04: a copy signed again is checked like any other
                    # checkpoint, and refused unless its prev still equals the
                    # state, whether or not it carries a proof.
                    self._require_prev_equals_state(checkpoint_continuity)
                continuity_grade = self._check_checkpoint_continuity(checkpoint_continuity)
                if signed_again and continuity_grade == CONTINUITY_GRADE_WITNESSED:
                    # A copy signed again passed the same checks but carries no
                    # assertion (CLL -04), so its grade claims no more than
                    # the Receipt does, and it moves no state.
                    continuity_grade = CONTINUITY_GRADE_REGISTERED

            # 1. Append to the SAME append-only CT log; the entry's payload_hash
            #    IS the SCITT entry hash, and (per ct_leaf_payload) its CT leaf
            #    preimage is the raw 32 bytes of that hash. Build the inclusion
            #    proof + current root under the same lock so the returned
            #    leaf_index/tree_size match the receipt exactly.
            # Feed the SAME bytes we hashed for entry_hash into the leaf
            # commitment -- entry_hash IS the CT leaf preimage hex (see the
            # entry_hash derivation comment above), so they must never diverge.
            entry = self._append_log(_LOG_KIND_SCITT, preimage_bytes, logged_at)
            leaf_index = entry.log_index
            tree_size = self._tree.size
            audit_hex = self._tree.audit_path(leaf_index, tree_size)
            root_hex = self._tree.root(tree_size)

            audit_path = [bytes.fromhex(h) for h in audit_hex]
            root = bytes.fromhex(root_hex)

            # CLL -04 Receipt Requirements: `cll-continuity` = [status,
            # Sig_structure digest], only for a COSE checkpoint in the
            # first-checkpoint case (nothing held for the log, prev_size 0:
            # status 0) or the continuity-checked case (both checks ran and
            # passed: status 1). Never for a start of history, a proof-less
            # `registered` one, the JSON wire form (no Sig_structure) or a copy
            # of an earlier checkpoint signed again.
            continuity_assertion: tuple[int, bytes] | None = None
            if checkpoint_continuity is not None and not signed_again:
                continuity_assertion = self._continuity_assertion(checkpoint_continuity, continuity_grade)

            # 2. Assemble + sign the COSE Receipt (detached root payload).
            #    iat is this witness's OWN clock (logged_at, already read
            #    above for the log append) -- never the submitter's
            #    self-asserted checkpoint `issued_at`. grade is the caller's
            #    (None unless this is an enrolled checkpoint submission).
            # The stored (primary) Receipt is Ed25519, except for a CNSA 2.0 checkpoint,
            # whose only Receipt is ML-DSA-87 (capsule-anchor#201). An ML-DSA-65 opt-in is
            # issued below, beside the Ed25519 one.
            primary_alg = want_alg if want_alg == _COSE_ALG_ML_DSA_87 else _COSE_ALG_EDDSA
            primary_sign, primary_kid = self._signer_for(primary_alg)
            receipt = build_cose_receipt(
                tree_size=tree_size,
                leaf_index=leaf_index,
                audit_path=audit_path,
                root=root,
                sign=primary_sign,
                iat=int(logged_at.timestamp()),
                grade=grade,
                continuity=continuity_assertion,
                # RFC 9943 §6: iss, sub and kid are MUST on a Receipt. sub is
                # what the registered statement says it is about (its own CWT
                # sub, RFC 9943 §3 and Figure 10), else the entry it covers.
                iss=self.receipt_issuer,
                sub=subject or entry_hash,
                kid=primary_kid,
                alg=primary_alg,
            )

            # 3. Persist for idempotent dedup (still INSERT OR IGNORE as
            #    defence-in-depth across processes / durable backends), keyed
            #    under the (preferred) entry_hash computed above.
            if cache_key is not None and checkpoint_continuity.get("statement_id") is not None:
                # The Receipt and the identity of this exact statement in one
                # step: no failure leaves a Receipt another copy cannot see.
                self._store.put_checkpoint_registration(
                    store_key,
                    receipt,
                    leaf_index,
                    tree_size,
                    checkpoint_continuity["statement_id"],
                    checkpoint_continuity["log_id"],
                    checkpoint_continuity["sig_digest"],
                    entry_hash,
                    continuity_grade,
                )
            else:
                # A checkpoint (COSE, JSON or the legacy mmr-checkpoint payload) is never
                # resolved publicly by GET /entries/{id} (capsule-anchor#188).
                is_checkpoint = checkpoint_continuity is not None or checkpoint_fields is not None
                self._store.put_statement(
                    store_key,
                    receipt,
                    leaf_index,
                    tree_size,
                    origin=ORIGIN_CHECKPOINT if is_checkpoint else ORIGIN_PLAIN,
                )

            # 3b. Index by subject, when the statement claimed one -- lets a
            #     stranger later resolve "everything registered about
            #     <subject>" without knowing entry_hash in advance. The
            #     witness stores the subject, the entry_hash and
            #     `payload_digest` with its `payload_form` (payload_policy):
            #     the payload as submitted when the statement was made over a
            #     hash ("digest"), its SHA-256 when an embedded payload is
            #     stored detached ("sha256", the default), or the payload as
            #     submitted under the operator's opt-in cap ("embedded").
            #     Rows written before this policy keep what they stored
            #     (payload_form NULL). See get_statements_by_subject.
            if subject is not None:
                self._store.put_subject_index(subject, entry_hash, payload_digest, payload_form)

            # 3c. Keep the ML-DSA public key this checkpoint was verified under, in the same
            #     section as its Receipt (it rolls back with it): an ML-DSA kid is only a
            #     thumbprint, so an Auditor cannot redo the signature check without the key
            #     (RFC 9943 Section 5.1.1.2, CLL -05; capsule-anchor#197).
            if checkpoint_continuity is not None and checkpoint_continuity.get("producer_key"):
                self._store.put_checkpoint_key(
                    checkpoint_continuity["key_id"],
                    checkpoint_continuity["key_alg"],
                    checkpoint_continuity["producer_key"],
                )

            # 4. Advance the persisted STH to cover the new entry.
            #    This keeps GET /anchor/sth always current after any registration;
            #    the background refresh task also handles the idle-log case.
            self._sign_and_persist_sth()

            # 5. Commit the checkpoint witness state (only after a successful
            #    append/countersign -- a rejected/failed registration must not
            #    move the witness's notion of "last checkpoint seen" forward).
            if checkpoint_fields is not None:
                self._store.put_checkpoint_witness(
                    checkpoint_fields["log_id"],
                    mmr_size=checkpoint_fields["mmr_size"],
                    mmr_root=checkpoint_fields["mmr_root"],
                    key_id=checkpoint_fields["key_id"],
                    timestamp=checkpoint_fields["timestamp"],
                )

            # Stage-2: advance this witness's own chain-tip state ONLY on
            # first-seen (establishes the baseline) or a VERIFIED extension
            # (continuity-witnessed) -- never on a bare "registered"
            # (unproven) acceptance. Otherwise an unproven submission could
            # plant a bogus chain-tip and permanently break continuity
            # checking for every future HONEST, proof-bearing submission of
            # this log_id (a downgrade-triggered DoS on the exact property
            # this feature exists to provide) -- see
            # _check_checkpoint_continuity's docstring.
            if checkpoint_continuity is not None:
                self._advance_tip(checkpoint_continuity, continuity_grade)

            if want_alg != primary_alg:
                receipt = self._receipt_in_alg(
                    store_key, entry_hash, receipt, leaf_index, tree_size, want_alg
                )

        witness_info = (
            {**checkpoint_fields, "status": witness_status} if checkpoint_fields is not None else None
        )
        return StatementRegistration(
            would_refuse=would_refuse,
            receipt=receipt,
            entry_hash=entry_hash,
            leaf_index=leaf_index,
            tree_size=tree_size,
            entry_hash_scheme=scheme,
            checkpoint_witness=witness_info,
            subject=subject,
            continuity_grade=continuity_grade,
            receipt_grade=grade,
        )

    def register_entry(self, statement_bytes: bytes, cp: dict | None = None) -> StatementRegistration:
        """``POST /entries`` (capsule-anchor#207): register ``statement_bytes`` exactly as posted
        under the legacy rule, entry = SHA-256 of the bytes and CT leaf = those 32 octets, so a
        checkpoint statement's Receipt covers its History anchor (interop profile v1 6.2.2).

        The caller has already verified the statement. It is held to ``_check_against_held``,
        and this never changes a log's checkpoint witness state or the subject index. Idempotent: the same bytes return the stored Receipt.
        A row the public GET /entries/{id} could not serve (a checkpoint or pre-origin row under
        the same hash) raises ``EntryConflictError``; nothing is appended.

        ``cp`` is the verified checkpoint: a CNSA 2.0 one is answered under ML-DSA-87 as every
        checkpoint Receipt is (``ReceiptKeyUnavailableError`` when that key is not configured),
        and the Receipt's ``sub`` is the statement's own CWT subject (RFC 9943 Section 6)."""
        want_alg = self._resolve_receipt_alg(None, cp)
        decoded = _decode_cose_sign1(statement_bytes)
        subject = None
        if decoded is not None:
            try:
                protected = cbor2.loads(decoded[0]) if decoded[0] else {}
            except Exception:  # noqa: BLE001 - already verified; defensive only
                protected = {}
            if isinstance(protected, dict):
                subject = _peek_unauthenticated_subject(protected)
        if len(statement_bytes) > MAX_STATEMENT_BYTES:
            raise ValueError(f"statement too large: {len(statement_bytes)} bytes (max {MAX_STATEMENT_BYTES})")
        if self.entries_continuity and cp is not None:
            counted = self._register_entry_with_continuity(statement_bytes, cp, want_alg, subject)
            if counted is not None:
                return counted
        entry_hash = _legacy_entry_hash(statement_bytes)
        with self._writer_section():
            logged_at = _now()
            held = self._store.get_public_statement(entry_hash)
            if held is not None:
                receipt, leaf_index, tree_size = held
                return StatementRegistration(
                    receipt=receipt,
                    entry_hash=entry_hash,
                    leaf_index=leaf_index,
                    tree_size=tree_size,
                    entry_hash_scheme=ENTRY_HASH_SCHEME_LEGACY,
                    receipt_grade=_receipt_grade(receipt),
                )
            if self._store.get_statement(entry_hash) is not None:
                raise EntryConflictError("these bytes are already registered by a route that does not resolve publicly")
            ids = checkpoint_statement_ids(statement_bytes)
            prior = None if ids is None else self._store.get_checkpoint_statement(ids[0])
            if prior is not None and _registered_here(prior) and prior["entry_hash"] == entry_hash:
                # Registered under ``entries_continuity`` and pruned since: a second entry here
                # would later be answered as that registration.
                raise DuplicateCheckpointError(
                    "this checkpoint statement was already registered; its receipt is no longer held"
                )
            held_refusal = None
            if cp is not None:
                self._apply_checkpoint_checks(cp)
                # A fork of a held log, or another key's checkpoint under its id: refused under
                # ``CAPSULE_ANCHOR_ENTRIES_CHECKS=refuse``, else counted.
                held_refusal = self._held_refusal(cp)
                if held_refusal is not None and self.entries_checks == CHECKPOINT_CHECKS_REFUSE:
                    if held_refusal[0] == "log-key":
                        raise LogKeyMismatchError(held_refusal[1])
                    raise RollbackError(held_refusal[1])
            entry = self._append_log(_LOG_KIND_SCITT, statement_bytes, logged_at)
            leaf_index = entry.log_index
            tree_size = self._tree.size
            audit_path = [bytes.fromhex(h) for h in self._tree.audit_path(leaf_index, tree_size)]
            root = bytes.fromhex(self._tree.root(tree_size))
            sign, kid = self._signer_for(want_alg)
            receipt = build_cose_receipt(
                tree_size=tree_size,
                leaf_index=leaf_index,
                audit_path=audit_path,
                root=root,
                sign=sign,
                iat=int(logged_at.timestamp()),
                grade=None,
                continuity=None,
                iss=self.receipt_issuer,
                sub=subject or entry_hash,
                kid=kid,
                alg=want_alg,
            )
            self._store.put_statement(entry_hash, receipt, leaf_index, tree_size, origin=ORIGIN_ENTRY)
            self._sign_and_persist_sth()
        if cp is not None:
            if held_refusal is not None:
                self._tally(cp["log_id"], WOULD_REFUSE_HELD, held_refusal[1])
            self._count_checkpoint_checks(cp, keeps_something=False)
        return StatementRegistration(
            receipt=receipt,
            entry_hash=entry_hash,
            leaf_index=leaf_index,
            tree_size=tree_size,
            entry_hash_scheme=ENTRY_HASH_SCHEME_LEGACY,
            receipt_grade=None,
        )

    def _register_entry_with_continuity(
        self, statement_bytes: bytes, cp: dict, want_alg: int, subject: str | None
    ) -> StatementRegistration | None:
        """``POST /entries`` under ``entries_continuity``: the registration ``POST /checkpoints``
        makes (log key, continuity, the log's state), over the entry CLL's ``count_receipts``
        hashes: SHA-256 of the statement with its unprotected header emptied. ``None`` for a
        statement ``POST /checkpoints`` already took, which keeps the plain ``/entries`` answer."""
        try:
            entry_bytes = strip_unprotected(statement_bytes)
        except ValueError as exc:
            raise NotACheckpointError(f"not a tagged COSE_Sign1: {exc}") from None
        entry_hash = hashlib.sha256(entry_bytes).hexdigest()
        statement_id = cp["statement_id"]
        with self._writer_section():
            prior = self._store.get_checkpoint_statement(statement_id)
            if prior is not None:
                if not _registered_here(prior):
                    return None
                return self._resubmission_result(prior)
            # A row made before this setting, whose Receipt asserts nothing.
            for held_hash in (_legacy_entry_hash(statement_bytes), entry_hash):
                held = self._store.get_public_statement(held_hash)
                if held is not None:
                    receipt, leaf_index, tree_size = held
                    return StatementRegistration(
                        receipt=receipt,
                        entry_hash=held_hash,
                        leaf_index=leaf_index,
                        tree_size=tree_size,
                        entry_hash_scheme=ENTRY_HASH_SCHEME_LEGACY,
                        receipt_grade=_receipt_grade(receipt),
                    )
            if self._store.get_statement(entry_hash) is not None:
                raise EntryConflictError("these bytes are already registered by a route that does not resolve publicly")
            logged_at = _now()
            self._check_log_key(cp)
            self._apply_checkpoint_checks(cp)
            signed_again = bool(self._store.get_checkpoint_statements_by_digest(cp["log_id"], cp["sig_digest"]))
            try:
                if signed_again:
                    self._require_prev_equals_state(cp)
                grade = self._check_checkpoint_continuity(cp)
            except RollbackError:
                held_record = self._store.get_checkpoint_record(cp["log_id"], cp["mmr_size"])
                if held_record is not None and _same_checkpoint(held_record, cp):
                    # Not a fork: the checkpoint this witness holds, in other bytes.
                    raise HeldCheckpointError(
                        f"this witness already holds this checkpoint of log_id {cp['log_id']!r} "
                        "from another statement of it, and issues no second Receipt"
                    ) from None
                # As this route refuses one under ``entries_checks``: anyone holding a signed
                # checkpoint can post it, so no held size or root is named.
                raise RollbackError(
                    f"checkpoint does not extend what this witness holds for log_id {cp['log_id']!r}"
                ) from None
            if signed_again and grade == CONTINUITY_GRADE_WITNESSED:
                grade = CONTINUITY_GRADE_REGISTERED
            assertion = None if signed_again else self._continuity_assertion(cp, grade)
            entry = self._append_log(_LOG_KIND_SCITT, entry_bytes, logged_at)
            leaf_index = entry.log_index
            tree_size = self._tree.size
            audit_path = [bytes.fromhex(h) for h in self._tree.audit_path(leaf_index, tree_size)]
            root = bytes.fromhex(self._tree.root(tree_size))
            sign, kid = self._signer_for(want_alg)
            receipt = build_cose_receipt(
                tree_size=tree_size,
                leaf_index=leaf_index,
                audit_path=audit_path,
                root=root,
                sign=sign,
                iat=int(logged_at.timestamp()),
                grade=cp.get("grade"),
                continuity=assertion,
                iss=self.receipt_issuer,
                sub=subject or entry_hash,
                kid=kid,
                alg=want_alg,
            )
            # Publicly resolvable, so it is written first: the statement's identity row below
            # would otherwise file the Receipt as a checkpoint's.
            self._store.put_statement(entry_hash, receipt, leaf_index, tree_size, origin=ORIGIN_ENTRY)
            self._store.put_checkpoint_registration(
                entry_hash,
                receipt,
                leaf_index,
                tree_size,
                statement_id,
                cp["log_id"],
                cp["sig_digest"],
                entry_hash,
                grade,
            )
            if cp.get("producer_key"):
                self._store.put_checkpoint_key(cp["key_id"], cp["key_alg"], cp["producer_key"])
            self._sign_and_persist_sth()
            self._advance_tip(cp, grade)
            result = StatementRegistration(
                receipt=receipt,
                entry_hash=entry_hash,
                leaf_index=leaf_index,
                tree_size=tree_size,
                entry_hash_scheme=ENTRY_HASH_SCHEME_LEGACY,
                continuity_grade=grade,
                receipt_grade=cp.get("grade"),
            )
            self._record_checkpoint_read_surface(cp, result)
        self._count_checkpoint_checks(cp, keeps_something=grade != CONTINUITY_GRADE_REGISTERED)
        return result

    def entries_resubmission(self, statement_bytes: bytes) -> StatementRegistration | None:
        """The registration ``POST /entries`` made under ``entries_continuity`` of this statement,
        whatever its unprotected header, or ``None``. Answered before any check of it, so a key
        rotated since never turns it into a refusal. Changes no state."""
        ids = checkpoint_statement_ids(statement_bytes) if self.entries_continuity else None
        if ids is None:
            return None
        with self._writer_section():
            prior = self._store.get_checkpoint_statement(ids[0])
            if prior is None or not _registered_here(prior):
                return None
            return self._resubmission_result(prior)

    @staticmethod
    def _continuity_assertion(cp: dict, grade: str | None) -> tuple[int, bytes] | None:
        """CLL Receipt Requirements: ``cll-continuity`` is carried only for a COSE checkpoint
        that was checked against the held state, or is a log's first (``prev_size`` 0)."""
        sig_digest = cp.get("sig_digest")
        if sig_digest is None:
            return None
        if grade == CONTINUITY_GRADE_WITNESSED:
            return CONTINUITY_STATUS_CHECKED, bytes.fromhex(sig_digest)
        if grade == CONTINUITY_GRADE_FIRST_SEEN and cp["prev_size"] == 0:
            return CONTINUITY_STATUS_FIRST_CHECKPOINT, bytes.fromhex(sig_digest)
        return None

    def _check_checkpoint_consistency(self, cp: dict) -> str:
        """Validate ``cp`` against the log's last witnessed checkpoint for
        ``cp['log_id']``. Returns ``"first-seen"`` (nothing to be consistent
        with -- honestly graded, no continuity implied); a ``log_id`` this
        witness already holds raises ``RollbackError`` -- caller must not
        append/countersign on that path. Caller holds ``self._lock``.
        """
        prev = self._store.get_checkpoint_witness(cp["log_id"])
        if prev is None:
            return "first-seen"
        # This path carries no consistency proof and its key_id is a
        # self-asserted label nothing verifies, so it takes only a log's
        # FIRST checkpoint. Its refusal names no size or root: anyone can
        # send this payload under any log_id, and the tip would show the
        # log's cadence (capsule-anchor#110, ruling u226).
        raise RollbackError(
            f"this witness already holds a checkpoint for log_id={cp['log_id']!r}; the "
            "mmr-checkpoint statement path takes only a log's first checkpoint. Submit later "
            "checkpoints to POST /checkpoints, signed by the log's own key"
        )

    def _advance_tip(self, cp: dict, continuity_grade: str | None) -> None:
        """Move ``cp``'s log tip to ``cp`` when it earned first-seen or
        continuity-witnessed, never on a bare "registered" (see the comment
        at the call in ``register_signed_statement_full``). Caller holds the
        writer section."""
        if continuity_grade in (CONTINUITY_GRADE_FIRST_SEEN, CONTINUITY_GRADE_WITNESSED):
            self._store.put_checkpoint_witness(
                cp["log_id"],
                mmr_size=cp["mmr_size"],
                mmr_root=cp["root"],
                key_id=cp["key_id"],
                timestamp=cp["timestamp"],
                key_alg=cp.get("key_alg"),
            )

    def _bound_tip(self, cp: dict) -> dict | None:
        """The continuity tip ``cp`` is checked against. For an UNENROLLED
        ``log_id``, a tip whose ``key_id`` is a legacy self-asserted label (not
        a 32-byte key) counts as none: it binds no key and proves nothing, so
        the next verified checkpoint is graded first-seen and binds its own
        key. Caller holds ``self._lock``."""
        tip = self._store.get_checkpoint_witness(cp["log_id"])
        if tip is not None and cp.get("grade") is None and not _is_raw_key_hex(
            tip["key_id"], tip.get("key_alg")
        ):
            return None
        return tip

    def _check_log_key(self, cp: dict) -> None:
        """Ownership before anything else about ``cp``'s log (capsule-anchor#110):
        an UNENROLLED ``log_id`` belongs to the key of its stored continuity
        tip, the first key this witness accepted for it. Raises
        ``LogKeyMismatchError`` for any other key. Runs before the receipt
        cache too, so a digest pre-registered on ``/register`` cannot carry a
        stranger's checkpoint onto the read surface.

        Enrolled submitters carry a grade and are verified under their
        pinned key, which may be rotated, so they skip this. A tip whose
        ``key_id`` is not a 32-byte key, or a 48-byte SHA-384 thumbprint
        with ``key_alg`` -50 (the legacy ``mmr-checkpoint`` path stores a
        self-asserted label), binds nothing. Caller holds
        ``self._lock``."""
        if cp.get("grade") is not None:
            return
        tip = self._bound_tip(cp)
        if tip is None:
            return
        if (cp["key_id"], cp.get("key_alg")) != (tip["key_id"], tip.get("key_alg")):
            raise LogKeyMismatchError(
                f"log_id {cp['log_id']!r} belongs to another checkpoint key; a log that "
                "changes its key must start a NEW log_id"
            )

    @staticmethod
    def _extends(cp: dict, state: dict) -> bool:
        """Whether ``cp``'s ``prev_size``/``prev_root`` are ``state``. A zero-length
        ``prev_commitment`` at size 0 is parsed as ``prev_root`` "", while the
        empty log's stored root is zero bytes of the log's hash width (32, or 48
        for a CNSA 2.0 log): those two are the same state.
        Any other ``prev_root`` must equal the stored one."""
        if cp["prev_size"] != state["mmr_size"]:
            return False
        return cp["prev_root"] == state["mmr_root"] or (cp["prev_size"] == 0 and cp["prev_root"] == "")

    def _require_prev_equals_state(self, cp: dict) -> None:
        """Refuse ``cp`` with ``ContinuityMismatchError`` when the state held
        for its log is not the ``prev_size``/``prev_root`` it claims. Caller
        holds the writer section."""
        prev = self._bound_tip(cp)
        if prev is not None and not self._extends(cp, prev):
            raise ContinuityMismatchError(
                f"checkpoint for log_id={cp['log_id']!r} prev_size/prev_root does not match "
                f"this witness's own last-accepted checkpoint (accepted mmr_size="
                f"{prev['mmr_size']}, root={prev['mmr_root']}; submitted prev_size="
                f"{cp['prev_size']}, prev_root={cp['prev_root']}) -- refusing to co-sign "
                "(fork or misordered continuity claim)",
                last_accepted_mmr_size=prev["mmr_size"],
                last_accepted_root=prev["mmr_root"],
            )

    def _check_checkpoint_continuity(self, cp: dict, tip: dict | None = None) -> str:
        """:meth:`_continuity_grade`, with every refusal of it; under ``refuse`` an accepted
        checkpoint whose claims are out of key order is only ``registered``: it is not
        continuity-asserted and moves no state."""
        grade = self._continuity_grade(cp, tip)
        if cp.get("claims_out_of_order") and self.checkpoint_checks == CHECKPOINT_CHECKS_REFUSE:
            return CONTINUITY_GRADE_REGISTERED
        return grade

    def _continuity_grade(self, cp: dict, tip: dict | None = None) -> str:
        """Stage-2 continuity gate for ``POST /checkpoints``. Caller holds ``self._lock``
        (same discipline as ``_check_checkpoint_consistency``).

        ``cp`` is the output of ``checkpoint_cose.parse_and_verify_checkpoint_cose``
        / ``checkpoint_json.parse_and_verify_checkpoint_json`` -- already
        structurally validated, signature already independently verified by
        the caller, and (per ``register_signed_statement_full``'s docstring)
        guaranteed to be a GENUINELY NEW checkpoint, never a resubmission.

        Three outcomes:

        * ``CONTINUITY_GRADE_FIRST_SEEN`` -- this witness has never seen
          ``cp['log_id']`` before. Nothing to be consistent with; no
          continuity implied. This is the honest grade even if the LOG
          ITSELF has a long history -- "first-seen" describes what THIS
          witness knows, not what is objectively true of the log.
        * ``CONTINUITY_GRADE_REGISTERED`` -- a known ``log_id``, but ``cp``
          carries no ``consistency_proof``. Registered only, exactly like
          stage 1, under consistency-proof policy ``off`` or ``warn``
          (``warn`` also logs and counts it). Under ``enforce`` a NATIVE
          log's proof-less checkpoint is instead refused with
          ``ConsistencyProofRequiredError``; foreign accumulators and the
          JSON wire form are never refused for lack of proof -- see
          ``_apply_consistency_proof_policy``. This witness's chain-tip
          state is deliberately NOT advanced for this grade -- see the
          caller.
        * ``CONTINUITY_GRADE_WITNESSED`` -- a known ``log_id``, ``cp`` carries
          a ``consistency_proof``, and BOTH checks below passed.

        Two checks, refuse on either (raises ``ContinuityMismatchError``,
        carrying this witness's own last-accepted ``(mmr_size, root)`` so an
        honest client that skipped a cadence can re-prove FROM the witness's
        view rather than its own stale ``prev``):

        (a) **Fork detection** -- ``cp['prev_size']``/``cp['prev_root']`` must
            equal this witness's own last-accepted ``(mmr_size, mmr_root)``
            for ``log_id`` EXACTLY. A checkpoint whose claimed prior doesn't
            match what this witness itself last accepted is presenting a
            DIFFERENT history than the one this witness has been building --
            whether that's a genuine fork or the client got confused about
            which checkpoint it was extending, it must not be co-signed as
            continuous.
        (b) **Extension-proof verification** --
            ``cll.checkpoint.core.verify_consistency`` must accept ``cp``'s
            ``consistency_proof`` as bridging this witness's last-accepted
            ``(root, mmr_size)`` to ``cp``'s own ``(root, mmr_size)``. Check
            (a) alone is NOT sufficient: it only compares CLAIMED field
            values, and a rewritten/truncated tail could be submitted with
            honest-looking (i.e. copied) ``prev_*`` fields -- the
            checkpoint's own signature covers the LIE, not the truth of the
            claim. Only an independently-checkable extension proof closes
            that gap. The witness never builds trees itself here: a SHA-256 log
            calls the PURE, imported ``cll.checkpoint.core.verify_consistency``;
            ``cll`` has no SHA-384 variant, so an MMR_SHA384 log (CNSA 2.0, CLL
            -05) goes through the module's ``verify_consistency``, the same
            math over SHA-384 (checked against the CLL vectors).
        """
        prev = self._bound_tip(cp) if tip is None else tip
        if prev is None:
            return CONTINUITY_GRADE_FIRST_SEEN

        # One hash per log (CLL -05): a root of the other width belongs to a log of the
        # other hash, which is a new log, whatever the proof policy or an empty prev says.
        if len(prev["mmr_root"]) != len(cp["root"]):
            raise ContinuityMismatchError(
                f"checkpoint for log_id={cp['log_id']!r} is over a "
                f"{len(cp['root']) // 2}-byte hash but this witness's last-accepted "
                f"checkpoint is over a {len(prev['mmr_root']) // 2}-byte one -- a log has one "
                "hash; a producer that changes it must start a NEW log_id",
                last_accepted_mmr_size=prev["mmr_size"],
                last_accepted_root=prev["mmr_root"],
            )

        proof = cp.get("consistency_proof")
        # CLL -04: a checkpoint whose log did not grow has no proof to carry;
        # it is continuity-checked when its prev equals the state (the parser
        # already made its commitment equal its prev_commitment).
        no_growth = proof is None and cp["prev_size"] == cp["mmr_size"]
        # A -04 checkpoint always extends the state it names (the parser already
        # required and verified its proof when the log grew), so it is never
        # let through on a proof policy: its prev must equal the state, a first
        # checkpoint (prev_size 0) of a log this witness knows included.
        if proof is None and not no_growth and not cp.get("draft04"):
            self._apply_consistency_proof_policy(cp, prev)
            return CONTINUITY_GRADE_REGISTERED

        if not self._extends(cp, prev):
            raise ContinuityMismatchError(
                f"checkpoint for log_id={cp['log_id']!r} prev_size/prev_root does not match "
                f"this witness's own last-accepted checkpoint (accepted mmr_size="
                f"{prev['mmr_size']}, root={prev['mmr_root']}; submitted prev_size="
                f"{cp['prev_size']}, prev_root={cp['prev_root']}) -- refusing to co-sign "
                "(fork or misordered continuity claim)",
                last_accepted_mmr_size=prev["mmr_size"],
                last_accepted_root=prev["mmr_root"],
            )

        if proof is not None and not verify_consistency(
            bytes.fromhex(prev["mmr_root"]),
            prev["mmr_size"],
            bytes.fromhex(cp["root"]),
            cp["mmr_size"],
            proof,
            cp.get("hash", "sha256"),
        ):
            raise ContinuityMismatchError(
                f"checkpoint for log_id={cp['log_id']!r} consistency_proof does not bridge "
                f"this witness's last-accepted (mmr_size={prev['mmr_size']}, "
                f"root={prev['mmr_root']}) to the submitted (mmr_size={cp['mmr_size']}, "
                f"root={cp['root']}) -- refusing to co-sign (possible rewritten/truncated tree)",
                last_accepted_mmr_size=prev["mmr_size"],
                last_accepted_root=prev["mmr_root"],
            )

        return CONTINUITY_GRADE_WITNESSED

    @staticmethod
    def _consistency_proof_policy_applies(cp: dict) -> bool:
        """True for a NATIVE CLL log: the COSE wire form (only
        ``checkpoint_cose.parse_and_verify_checkpoint_cose`` emits the
        ``consistency_proof`` key, even as ``None``) and not an enrolled
        foreign accumulator. The JSON wire form and every foreign
        accumulator are exempt: this witness cannot verify their
        accumulator, so they stay ``observed-only``."""
        return "consistency_proof" in cp and not is_observed_only(cp.get("grade"))

    def _apply_consistency_proof_policy(self, cp: dict, prev: dict) -> None:
        """A proof-less checkpoint for a ``log_id`` this witness has already
        accepted. Under ``enforce``, refuse a native log's checkpoint with
        ``ConsistencyProofRequiredError``; under ``warn``, accept it but log
        and count the refusal ``enforce`` would make; under ``off``, do
        nothing. Caller holds ``self._lock``."""
        if self.consistency_proof_policy == CONSISTENCY_PROOF_POLICY_OFF:
            return
        if not self._consistency_proof_policy_applies(cp):
            return
        log_id = cp["log_id"]
        restarted = cp["prev_size"] == 0 or cp["mmr_size"] <= prev["mmr_size"]
        message = (
            f"checkpoint for log_id={log_id!r} carries no consistency_proof, but this "
            f"witness already accepted a checkpoint for that log_id (accepted mmr_size="
            f"{prev['mmr_size']}, root={prev['mmr_root']}; submitted prev_size="
            f"{cp['prev_size']}, mmr_size={cp['mmr_size']}). Every checkpoint after a "
            "log's first must prove it extends the last accepted one"
        )
        if restarted:
            message += (
                ". This checkpoint does not extend the accepted one: if this node lost its "
                "local log state, it cannot prove continuity and must start a NEW log_id"
            )
        else:
            message += (
                ". Attach a consistency_proof from the accepted mmr_size; a node that lost "
                "its local log state must start a NEW log_id"
            )
        self._refuse_or_count(log_id, prev, message)

    def _refuse_or_count(self, log_id: str, prev: dict, message: str) -> None:
        """Under ``enforce`` raise ``ConsistencyProofRequiredError``; under
        ``warn`` log the would-refuse and count it per ``log_id``."""
        if self.consistency_proof_policy == CONSISTENCY_PROOF_POLICY_ENFORCE:
            raise ConsistencyProofRequiredError(
                message,
                last_accepted_mmr_size=prev["mmr_size"],
                last_accepted_root=prev["mmr_root"],
            )
        count = self.consistency_proof_would_refuse.get(log_id, 0) + 1
        self.consistency_proof_would_refuse[log_id] = count
        logger.warning(
            "consistency_proof_required would-refuse (policy=warn) log_id=%r count=%d: %s",
            log_id,
            count,
            message,
        )

    def _apply_checkpoint_checks(self, cp: dict) -> None:
        """Under ``refuse``, raise for what the parser found in ``cp``."""
        if self.checkpoint_checks != CHECKPOINT_CHECKS_REFUSE:
            return
        if cp.get("kid_refusal"):
            raise CheckpointSignatureError(cp["kid_refusal"])
        if cp.get("check_refusal"):
            raise NotACheckpointError(cp["check_refusal"])

    def _count_checkpoint_checks(self, cp: dict, *, keeps_something: bool) -> None:
        """``count``: tally what ``refuse`` would have done differently with ``cp``, which
        was just registered. ``keeps_something``: it was given an assertion or moved state."""
        if self.checkpoint_checks == CHECKPOINT_CHECKS_REFUSE:
            return
        refusal = cp.get("kid_refusal") or cp.get("check_refusal")
        if refusal:
            self._tally(cp["log_id"], WOULD_REFUSE, refusal)
        elif cp.get("claims_out_of_order") and keeps_something:
            self._tally(cp["log_id"], WOULD_LOSE_CONTINUITY, "claims out of order")

    def _check_against_held(self, cp: dict) -> None:
        """Raise when ``cp`` does not fit what this witness holds for its log: signed by
        another key (``LogKeyMismatchError``), or a fork or rewrite of it (``RollbackError``).
        A checkpoint this witness already holds at its size fits; any other is put to the
        continuity check ``POST /checkpoints`` runs. Moves no state. Every route that
        registers a checkpoint without advancing the log's state calls this. Caller holds the
        writer section."""
        self._check_log_key(cp)
        tip = self._bound_tip(cp)
        if tip is None:
            return
        held = tip if cp["mmr_size"] == tip["mmr_size"] else None
        if cp["mmr_size"] < tip["mmr_size"]:
            # Only a record whose continuity was proved says what the log's history is.
            record = self._store.get_checkpoint_record(cp["log_id"], cp["mmr_size"])
            held = {"mmr_root": record["root"]} if record is not None and _proves_continuity(record) else None
        if held is not None and held["mmr_root"] == cp["root"]:
            return
        self._check_checkpoint_continuity(cp, tip)

    def _held_refusal(self, cp: dict) -> tuple[str, str] | None:
        """``_check_against_held`` as ``(code, detail)``. The detail names no size or root:
        anyone holding a signed checkpoint can post it to these routes."""
        try:
            self._check_against_held(cp)
        except LogKeyMismatchError as exc:
            return "log-key", f"log_key_mismatch: {exc}"
        except RollbackError:
            return "continuity", f"checkpoint does not extend what this witness holds for log_id {cp['log_id']!r}"
        return None

    def _apply_register_checks(
        self, refusal: tuple[str, str] | None, cp: dict | None
    ) -> tuple[str, str] | None:
        """``screen_statement``'s answer under this service's settings and state: raise under
        ``register_checks=refuse``, else return what it would have raised for. A checkpoint is
        also held to what ``POST /entries`` holds one to: the claim-level checks under
        ``checkpoint_checks=refuse``, and what this witness holds for its log, read as of this
        registration. Caller holds the writer section."""
        # Under ``entries_continuity`` no route gives a fork or another key's checkpoint a Receipt,
        # whatever else is counted about it. The held state is read once.
        enforced = self.register_checks == CHECKPOINT_CHECKS_REFUSE
        must_hold = self.entries_continuity and not enforced
        held = None
        if refusal is None and cp is not None:
            claim_checks = self.checkpoint_checks == CHECKPOINT_CHECKS_REFUSE
            if claim_checks and cp.get("kid_refusal"):
                refusal = ("signature", cp["kid_refusal"])
            elif claim_checks and cp.get("check_refusal"):
                refusal = ("checkpoint", cp["check_refusal"])
            else:
                refusal = held = self._held_refusal(cp)
            if refusal is not None and held is None and must_hold:
                held = self._held_refusal(cp)
        if must_hold and held is not None:
            refusal, enforced = held, True
        if refusal is None or not enforced:
            return refusal
        code, detail = refusal
        if code == "signature":
            raise CheckpointSignatureError(detail)
        if code == "log-key":
            raise LogKeyMismatchError(detail)
        if code == "continuity":
            raise RollbackError(detail)
        raise NotACheckpointError(detail)

    def count_register_refusal(self, code: str, detail: str) -> None:
        """``count``: tally a statement ``refuse`` would have turned away. Called once it is
        registered, outside the writer section."""
        with self._tally_lock:
            count = self.register_checks_tally.get(code, 0) + 1
            self.register_checks_tally[code] = count
        logger.warning("register checks (count only) would-refuse code=%s count=%d: %r", code, count, detail[:200])

    def _tally(self, log_id: str, kind: str, reason: str) -> None:
        with self._tally_lock:
            count = self.checkpoint_checks_tally.get((log_id, kind), 0) + 1
            self.checkpoint_checks_tally[(log_id, kind)] = count
        logger.warning("checkpoint checks (count only) %s log_id=%r count=%d: %s", kind, log_id, count, reason)

    def witness_checkpoint(self, cp: dict) -> StatementRegistration:
        """Checkpoint-only registration for ``POST /checkpoints``, stage 2: checkpoint-aware,
        per-``log_id`` continuity checking.

        ``cp`` is the output of ``checkpoint_cose.parse_and_verify_checkpoint_cose``
        (already structurally validated, with its COSE_Sign1 signature
        already independently verified by the caller) -- this method does
        not re-check either, it only registers + continuity-checks.

        Dispatches as a bare digest (``bytes.fromhex(_checkpoint_digest(cp))``)
        through the SAME CT-log append/dedup/counter-sign path as
        ``POST /v1/digest``. The digest bytes never decode as a COSE_Sign1,
        so this never triggers the LEGACY ``_check_checkpoint_consistency``
        (that stays scoped to the ``mmr-checkpoint`` payload path). Instead
        ``cp`` itself is threaded through as ``checkpoint_continuity``, which
        runs ``_check_checkpoint_continuity`` inside the SAME lock as the
        statement cache-check + append (see
        ``register_signed_statement_full``'s docstring) -- never co-signing a
        checkpoint that fails either continuity check.

        Also updates the queryable read surface (``get_checkpoint_readback``)
        and equivocation flag -- see ``_record_checkpoint_read_surface``. That
        surface detects a DIFFERENT root at the SAME (log_id, mmr_size)
        position (an equivocation already flagged loudly on read); this
        method's own continuity gate additionally REFUSES a NEW submission at
        a NEW position whose claimed continuity is fork/rewrite evidence,
        before it is ever co-signed.
        """
        digest_hex = _checkpoint_digest(cp)
        statement_id = cp.get("statement_id")
        # The read-surface record commits in the same writer section as the
        # receipt and the tip. Written after it, a retry on another instance
        # could find the receipt with no record and store its own grade
        # first, and the first writer's record would not replace it
        # (capsule-anchor#120).
        with self._writer_section():
            cache_key: str | None = None
            signed_again = False
            if statement_id is not None:
                prior = self._store.get_checkpoint_statement(statement_id)
                if prior is not None:
                    return self._resubmission_result(prior)
            self._apply_checkpoint_checks(cp)
            if statement_id is not None:
                # Every COSE statement gets a Receipt and a cache key of its
                # own, so none can be replaced by another (a plain
                # `/register` of the same digest included) when the cache is
                # pruned.
                cache_key = f"checkpoint-statement:{statement_id}"
                # The same checkpoint signed again: the same Sig_structure
                # already registered for this log under this policy (CLL
                # -04), whatever key signed it.
                signed_again = bool(
                    self._store.get_checkpoint_statements_by_digest(cp["log_id"], cp["sig_digest"])
                )
            result = self.register_signed_statement_full(
                bytes.fromhex(digest_hex),
                grade=cp.get("grade"),
                checkpoint_continuity=cp,
                cache_key=cache_key,
                signed_again=signed_again,
            )
            self._record_checkpoint_read_surface(cp, result)
        self._count_checkpoint_checks(cp, keeps_something=result.continuity_grade != CONTINUITY_GRADE_REGISTERED)
        return result

    def continuity_reason(self, result: StatementRegistration, cose_bytes: bytes | None) -> str | None:
        """Why ``result``'s Receipt carries no ``cll-continuity``, or ``None`` when it does.
        Read from the statement (``None`` for the JSON form) and from what was registered,
        so a resubmission gets the same answer whatever the settings are by then."""
        receipt = _decode_cose_sign1(result.receipt)
        if receipt is not None and _COSE_CONTINUITY_LABEL in cbor2.loads(receipt[0]):
            return None
        if cose_bytes is None:
            return "the JSON form carries no continuity assertion"
        payload = _decode_cose_sign1(cose_bytes)[2]
        claims = cbor2.loads(payload)
        prev_size, size = claims.get("prev_size"), claims.get("log_size")
        if claims.get("consistency_proof") is None and prev_size not in (0, size):
            return "no consistency_proof"
        if result.continuity_grade == CONTINUITY_GRADE_REGISTERED:
            from .checkpoint_cose import _claim_checks

            # Without a proof at prev_size 0, a log the witness already held restarted (the
            # proof policy let it through) or, under refuse, key order lowered a first
            # checkpoint. The registration does not record which, so that answer names both.
            restart_possible = claims.get("consistency_proof") is None and prev_size == 0 and size != 0
            if _claim_checks(payload, claims.get("issued_at"))[1]:
                if restart_possible:
                    return "claims out of order, or no consistency_proof for a log already held"
                return "claims out of order"
            statement_id, sig_digest = checkpoint_statement_ids(cose_bytes)
            prior = self._store.get_checkpoint_statement(statement_id)
            # A second registration of one Sig_structure is a copy signed again.
            if prior and len(self._store.get_checkpoint_statements_by_digest(prior["log_id"], sig_digest)) > 1:
                return "a checkpoint signed again carries no assertion"
            if restart_possible:
                return "no consistency_proof"
        return "the witness holds no earlier checkpoint that this one was checked against"

    def checkpoint_resubmission(self, cose_bytes: bytes) -> StatementRegistration | None:
        """The earlier registration of a checkpoint statement submitted again
        byte for byte (its ``protected``, ``payload`` and ``signature``), or
        ``None`` when it is not one. CLL -04 recognizes a resubmission before
        any check of the checkpoint, so a later change (a rotated key, say)
        never turns it into a refusal. Changes no state. Raises
        ``DuplicateCheckpointError`` when its Receipt is no longer held."""
        ids = checkpoint_statement_ids(cose_bytes)
        if ids is None:
            return None
        with self._writer_section():
            prior = self._store.get_checkpoint_statement(ids[0])
            return None if prior is None else self._resubmission_result(prior)

    def _resubmission_result(self, prior: dict) -> StatementRegistration:
        """Answer a resubmission with the Receipt of the registration it repeats.
        Caller holds the writer section."""
        cached = self._store.get_statement(prior["cache_key"])
        if cached is None:
            raise DuplicateCheckpointError(
                "this checkpoint statement was already registered; its receipt is no longer held"
            )
        receipt_bytes, leaf_index, tree_size = cached
        # A CNSA 2.0 log's Receipt is ML-DSA-87 (capsule-anchor#201); one registered before this
        # witness signed those is answered with a new ML-DSA-87 Receipt over its leaf, as a plain
        # resubmission is. The log's key is the one its stored tip is bound to.
        tip = self._store.get_checkpoint_witness(prior["log_id"])
        if tip is not None and tip.get("key_alg") == _COSE_ALG_ML_DSA_87 and len(tip["key_id"]) == 96:
            want = self._resolve_receipt_alg(None, {"key_alg": tip["key_alg"], "key_id": tip["key_id"]})
            receipt_bytes = self._receipt_in_alg(
                prior["cache_key"], prior["entry_hash"], receipt_bytes, leaf_index, tree_size, want
            )
        return StatementRegistration(
            receipt=receipt_bytes,
            entry_hash=prior["entry_hash"],
            leaf_index=leaf_index,
            tree_size=tree_size,
            entry_hash_scheme=ENTRY_HASH_SCHEME_LEGACY,
            continuity_grade=prior["continuity_grade"],
            receipt_grade=_receipt_grade(receipt_bytes),
        )

    def _record_checkpoint_read_surface(self, cp: dict, result: StatementRegistration) -> None:
        """Record ``cp`` on the per-``log_id`` read surface, keyed by its
        exact (``log_id``, ``mmr_size``) position.

        A second checkpoint submitted for the SAME position with a
        DIFFERENT root is equivocation (a fork attempt): the first-seen
        record is preserved as evidence and the conflict is appended to
        ``_store.get_checkpoint_equivocations`` so a watcher sees it on the
        read surface -- backing the "the log cannot equivocate" claim.
        """
        with self._lock:
            self._store.put_checkpoint_record(
                cp["log_id"],
                cp["mmr_size"],
                {
                    "root": cp["root"],
                    "prev_size": cp["prev_size"],
                    "prev_root": cp["prev_root"],
                    "key_id": cp["key_id"],
                    "key_alg": cp.get("key_alg"),
                    "timestamp": cp["timestamp"],
                    "grade": result.receipt_grade,
                    "entry_hash": result.entry_hash,
                    "entry_hash_scheme": result.entry_hash_scheme,
                    "leaf_index": result.leaf_index,
                    "tree_size": result.tree_size,
                    "receipt": result.receipt,
                    "continuity_grade": result.continuity_grade,
                },
            )

    def get_checkpoint_key(self, kid_hex: str) -> tuple[int, bytes] | None:
        """The ``(alg, public key)`` an ML-DSA checkpoint with this ``kid`` (hex) was verified
        under, or ``None`` (none was registered, or it was registered before the key was kept).
        Raises ``ValueError`` for a stored key that is not the thumbprint's: never served."""
        from .checkpoint_keys import HASH_BY_KID_LEN, ml_dsa_thumbprint

        # Under the service lock: a registration that rolls back after writing its key must
        # not be seen half-done (the in-memory store lets a concurrent read see a write early).
        with self._lock:
            held = self._store.get_checkpoint_key(kid_hex)
        if held is None:
            return None
        alg, key = held
        if ml_dsa_thumbprint(alg, key, HASH_BY_KID_LEN[len(kid_hex) // 2]).hex() != kid_hex:
            raise ValueError("the stored key does not match its kid")
        return held

    def get_checkpoint_readback(self, log_id: str, *, cose_enrolled: bool = False) -> dict | None:
        """Read-only resolve for ``GET /checkpoints/{log_id}``.

        Returns the last proven checkpoint of ``log_id`` (its claims, the
        receipt/entry-hash evidence, and its countersign ``grade``), every
        equivocation flagged for it, and under ``unproven`` the checkpoints a
        native log registered without a consistency proof. Those never become
        the log's state, whatever the proof policy: anyone holding the log's
        key can sign a second history without one. A log of which only
        unproven records are held answers with no ``mmr_size``. ``None`` if
        this ``log_id`` was never witnessed by ``POST /checkpoints``. A pure
        read -- never registers or mutates anything.
        """
        with self._lock:
            # Unproven first: a proven checkpoint that takes an unproven one's
            # position between two of these reads then lists both, never neither.
            unproven = self._store.get_unproven_checkpoint_records(log_id, cose_enrolled)
            last = self._store.get_last_checkpoint_record(log_id, cose_enrolled)
            equivocations = self._store.get_checkpoint_equivocations(log_id)
        if last is None:
            if not unproven:
                return None
            return {"equivocations": equivocations, "unproven": unproven}
        # The grade the receipt signs; a receipt from before grades were
        # signed carries none, and the stored grade stands.
        grade = _receipt_grade(last["receipt"]) or last["grade"]
        return {**last, "grade": grade, "equivocations": equivocations, "unproven": unproven}

    def checkpoint_owner_key(self, log_id: str) -> tuple[str, int | None] | None:
        """The ``(key_id, key_alg)`` an UNENROLLED ``log_id`` is bound to: the key of the
        stored continuity tip, which ``_check_checkpoint_continuity`` lets no
        other key move (capsule-anchor#110). ``None`` if this witness holds no
        checkpoint for ``log_id``. Enrolled log ids use their pinned key
        instead (``submitters.py``), never this."""
        tip = self._store.get_checkpoint_witness(log_id)
        if tip is None or not _is_raw_key_hex(tip["key_id"], tip.get("key_alg")):
            return None
        return tip["key_id"], tip.get("key_alg")

    def prune_expired_statements(self, now: datetime | None = None) -> int:
        """Age out cached receipts older than ``CAPSULE_ANCHOR_ENTRY_RETENTION``.

        Returns the number pruned; ``0`` (and no store call) when the knob is
        unset/unlimited -- the default, so upgrading to this code is a no-op
        until an operator opts in. ``now`` is injectable for deterministic
        testing; defaults to the real clock. See ``anchoring.retention`` for
        the policy and why this only touches the receipt cache, never the
        append-only log or the root history.
        """
        from capsule_anchor.anchoring.retention import entry_retention_seconds

        seconds = entry_retention_seconds()
        if seconds is None:
            return 0
        cutoff = (now or _now()) - timedelta(seconds=seconds)
        with self._lock:
            return self._store.prune_statements_older_than(cutoff)

    # --- Receipt algorithm (capsule-anchor#201) ---------------------------------------------

    def _resolve_receipt_alg(self, requested: int | None, cp: dict | None) -> int:
        """The COSE alg a Receipt is signed under: Ed25519 (-19) by default, ML-DSA-65 (-49)
        only on request, and ML-DSA-87 (-50) for a CNSA 2.0 checkpoint whether or not asked
        (Sherlock's ruling on capsule-anchor#201). Raises ``ReceiptAlgError`` for a request that
        conflicts with that, ``ReceiptKeyUnavailableError`` when the key for the result is not
        configured, so a caller never gets a different algorithm than the rule gives."""
        if requested not in (None, _COSE_ALG_ML_DSA_65):
            raise ReceiptAlgError("only ML-DSA-65 can be requested as a Receipt algorithm")
        if cp is not None and cp.get("key_alg") == _COSE_ALG_ML_DSA_87 and len(cp["key_id"]) == 96:
            if requested is not None:
                raise ReceiptAlgError(
                    "a CNSA 2.0 checkpoint's Receipt is always ML-DSA-87; ML-DSA-65 cannot be requested"
                )
            want = _COSE_ALG_ML_DSA_87
        else:
            want = requested if requested is not None else _COSE_ALG_EDDSA
        if want != _COSE_ALG_EDDSA and want not in self._mldsa_keys:
            name = "ML-DSA-87" if want == _COSE_ALG_ML_DSA_87 else "ML-DSA-65"
            raise ReceiptKeyUnavailableError(f"this witness has no {name} Receipt key configured")
        return want

    def _signer_for(self, alg: int):
        """``(sign, kid)`` for Receipts under ``alg``: the authority Ed25519 key, or the
        configured ML-DSA key with its COSE Key Thumbprint as the ``kid``."""
        if alg in _ED25519_ALGS:
            return (
                lambda payload: bytes.fromhex(self._attestor.attest(payload).signature),
                self._attestor.key_id.encode("utf-8"),
            )
        key = self._mldsa_keys.get(alg)
        if key is None:
            raise ReceiptKeyUnavailableError(f"no Receipt key is configured for COSE alg {alg}")
        return key.sign, key.kid

    @staticmethod
    def _receipt_alg(receipt: bytes) -> int | None:
        decoded = _decode_cose_sign1(receipt)
        if decoded is None:
            return None
        try:
            alg = cbor2.loads(decoded[0]).get(_COSE_ALG_LABEL)
        except Exception:  # noqa: BLE001 - a malformed stored Receipt has no alg
            return None
        return alg if isinstance(alg, int) else None

    def _receipt_in_alg(
        self, store_key: str, entry_hash: str, receipt: bytes, leaf_index: int, tree_size: int, alg: int
    ) -> bytes:
        """``receipt`` when it is already under ``alg`` (Ed25519 -8 and -19 count as one),
        else the Receipt for the same leaf under ``alg``: the stored one, or a new one signed
        and stored now. Caller holds the writer section, so two requests never sign twice."""
        have = self._receipt_alg(receipt)
        if have == alg or (have in _ED25519_ALGS and alg in _ED25519_ALGS):
            return receipt
        if alg in _ED25519_ALGS and have is None:
            return receipt  # the default asks for no change: whatever was stored is the answer
        held = self._store.get_alt_receipt(store_key, alg)
        if held is not None:
            return held
        stored = self._store.put_alt_receipt(
            store_key, alg, self._resign_receipt(entry_hash, receipt, leaf_index, tree_size, alg)
        )
        if stored is None:
            # The Receipt row this one belongs to was pruned (retention) since it was read.
            raise ReceiptReissueError("the registration's Receipt is no longer held; retry")
        return stored

    def _resign_receipt(
        self, entry_hash: str, receipt: bytes, leaf_index: int, tree_size: int, alg: int
    ) -> bytes:
        """A Receipt under ``alg`` for the leaf ``receipt`` covers: the same ``iat``, ``sub``,
        grade and continuity, this witness's current ``iss``, and the key for ``alg``. The leaf
        at ``leaf_index`` must be ``entry_hash``'s, so a row that does not match its tree is
        never signed. Raises ``ReceiptReissueError`` otherwise."""
        decoded = _decode_cose_sign1(receipt)
        if decoded is None:
            raise ReceiptReissueError("the stored Receipt is not a COSE_Sign1")
        try:
            protected = cbor2.loads(decoded[0])
            claims = dict(protected[HDR_CWT_CLAIMS])
            proof = self.inclusion_proof_ct(leaf_index, tree_size)
            if proof.leaf_hash != ct.leaf_hash(bytes.fromhex(entry_hash)):
                raise ReceiptReissueError("the leaf at the stored position is not this entry")
            continuity = protected.get(_COSE_CONTINUITY_LABEL)
            sign, kid = self._signer_for(alg)
            return build_cose_receipt(
                tree_size=tree_size,
                leaf_index=leaf_index,
                audit_path=[bytes.fromhex(h) for h in proof.audit_path],
                root=bytes.fromhex(proof.root_hash),
                sign=sign,
                iat=claims[_CWT_IAT],
                grade=protected.get(_COSE_GRADE_LABEL),
                continuity=(continuity[0], continuity[1]) if continuity is not None else None,
                iss=self.receipt_issuer,
                # A Receipt from before capsule-anchor#104 has no sub; an ML-DSA Receipt is new
                # and takes the entry-hash fallback RFC 9943 Section 6 needs, as a first
                # registration does. An Ed25519 re-issue keeps what was issued.
                sub=claims.get(_CWT_SUB) or (entry_hash if alg not in _ED25519_ALGS else None),
                kid=kid,
                alg=alg,
            )
        except (ReceiptReissueError, ReceiptKeyUnavailableError, StoreUnavailable, WriterBusy):
            raise
        except Exception as exc:  # noqa: BLE001 - any other failure must not sign or leak detail
            logger.warning("capsule-anchor#201: cannot sign the Receipt for %s: %r", entry_hash, exc)
            raise ReceiptReissueError("the Receipt cannot be signed; retry") from exc

    def mldsa_receipt_keys(self) -> list:
        """The configured ML-DSA Receipt keys, by COSE alg order (-50 before -49 is irrelevant)."""
        return [self._mldsa_keys[a] for a in sorted(self._mldsa_keys)]

    def get_public_receipt(self, entry_hash: str, alg: int | None = None) -> tuple[bytes, int, int] | None:
        """The Receipt for ``GET /entries/{id}``: only one first registered by a plain
        registration. Never a checkpoint receipt (its grade and continuity are shown only to a
        read signed with the log's own key, capsule-anchor#110) and never a row from before
        origins were recorded. Purely a read. ``alg`` -49 reads the ML-DSA-65 Receipt an opt-in
        registration stored beside it (``None`` when none was issued); nothing is signed here."""
        held = self._store.get_public_statement(entry_hash)
        if held is None or alg is None or alg in _ED25519_ALGS:
            return held
        alt = self._store.get_alt_receipt(entry_hash, alg)
        return None if alt is None else (alt, held[1], held[2])

    def reissue_public_receipt(
        self,
        entry_hash: str,
        receipt: bytes,
        leaf_index: int,
        tree_size: int,
        old_public_key: bytes,
    ) -> bytes:
        """Re-sign a plain-registration Receipt with the current key at its existing leaf
        (draft-ietf-scitt-scrapi-11 s2.1: a fresh Receipt "for the same Signed Statement at
        the same position"; capsule-anchor#191). No leaf is appended and nothing is stored.

        Everything signed stays as issued (``iat``, ``sub``, grade, continuity) except the
        ``kid`` and ``iss``, which are the current key's and the current issuer. Before
        signing, the leaf at ``leaf_index`` must be ``entry_hash``'s and the Receipt's own
        signature must verify under ``old_public_key`` over the historical root, so a row that
        does not match its tree is never re-signed. Raises ``ReceiptReissueError`` otherwise."""
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        from .checkpoint_keys import ml_dsa_public_key

        decoded = _decode_cose_sign1(receipt)
        if decoded is None:
            raise ReceiptReissueError("the stored Receipt is not a COSE_Sign1")
        protected_bstr, _unprotected, _payload, signature = decoded
        try:
            alg = self._receipt_alg(receipt)
            proof = self.inclusion_proof_ct(leaf_index, tree_size)
            root = bytes.fromhex(proof.root_hash)
            if proof.leaf_hash != ct.leaf_hash(bytes.fromhex(entry_hash)):
                raise ReceiptReissueError("the leaf at the stored position is not this entry")
            # The old signature must verify under its own algorithm's key (Ed25519, or the
            # ML-DSA key the retired entry names) before anything is re-signed.
            sig_structure = cbor2.dumps(["Signature1", protected_bstr, b"", root])
            if alg in _ED25519_ALGS:
                Ed25519PublicKey.from_public_bytes(old_public_key).verify(signature, sig_structure)
                new_alg = _COSE_ALG_EDDSA
            elif alg in (_COSE_ALG_ML_DSA_65, _COSE_ALG_ML_DSA_87):
                try:
                    ml_dsa_public_key(alg, old_public_key).verify(signature, sig_structure)
                except InvalidSignature as exc:
                    raise ReceiptReissueError("the stored Receipt does not verify under its key") from exc
                new_alg = alg
            else:
                raise ReceiptReissueError("the stored Receipt names an algorithm this witness cannot re-sign")
            # The same algorithm under the key signing now; none configured fails closed
            # (ReceiptKeyUnavailableError is a ReceiptReissueError's sibling, mapped to 503).
            return self._resign_receipt(entry_hash, receipt, leaf_index, tree_size, new_alg)
        except (ReceiptReissueError, StoreUnavailable, WriterBusy):
            raise
        except ReceiptKeyUnavailableError as exc:
            raise ReceiptReissueError(str(exc)) from exc
        except Exception as exc:  # noqa: BLE001 - any other failure must not sign or leak detail
            logger.warning("capsule-anchor#191: cannot re-issue the Receipt for %s: %r", entry_hash, exc)
            raise ReceiptReissueError("the Receipt cannot be re-issued; retry") from exc

    def get_registered_statement(
        self, entry_hash: str
    ) -> tuple[bytes, int, int] | None:
        """Read-only lookup of a registered statement by its CT entry hash.

        Returns ``(receipt_bytes, leaf_index, tree_size)`` if a statement with
        ``entry_hash`` was previously registered, else ``None``. Purely a read —
        NEVER appends to the log (contrast ``register_signed_statement``, which
        registers on a miss). Backs the ``GET /v1/inclusion/{capsule_id}``
        resolve route so an unknown capsule_id yields a 404, not a new entry.
        """
        cached = self._store.get_statement(entry_hash)
        if cached is not None:
            return cached
        # A COSE checkpoint's Receipt is cached under a key of its own
        # (`witness_checkpoint`); the digest still resolves to it.
        for row in self._store.get_checkpoint_statements_by_entry(entry_hash):
            cached = self._store.get_statement(row["cache_key"])
            if cached is not None:
                return cached
        return None

    def get_statements_by_subject(self, subject: str) -> list[dict]:
        """Discovery mechanism 2 (mesh-adjudication-witness-registration):
        resolve every statement registered under ``subject`` -- e.g. a
        judged/cited mesh node's key -- to its receipt + what this service
        kept of the statement's payload, with ``payload_form`` saying which
        (see ``payload_policy``; ``None`` for a row stored before it). Purely a read, and purely a witness function: this NEVER
        verifies the subject claim or anything about the record it points
        at (see ``_peek_unauthenticated_subject``) -- a caller who queries
        by subject must independently verify every entry after pulling the
        actual record through its own evidence door.

        Returns an empty list for a subject nothing was ever registered
        under (not an error -- an absent subject is a legitimate answer).
        """
        results: list[dict] = []
        for entry_hash, capsule_id_digest, payload_form in self._store.get_by_subject(subject):
            cached = self._store.get_statement(entry_hash)
            if cached is None:
                continue  # defensive: index and statement store are written together
            receipt_bytes, leaf_index, tree_size = cached
            results.append(
                {
                    "entry_hash": entry_hash,
                    "capsule_id_digest": capsule_id_digest,
                    "payload_form": payload_form,
                    "receipt": receipt_bytes,
                    "leaf_index": leaf_index,
                    "tree_size": tree_size,
                }
            )
        return results

    # --- inclusion proofs (TENANT ledger tree) -----------------------------
    def inclusion_proof(self, leaf_hashes: list[str], index: int) -> MerkleProof:
        """Build a Merkle inclusion proof for ``leaf_hashes[index]``.

        Over the TENANT ledger tree (engine-compatible Merkle semantics), NOT the CT log tree.
        A relying party uses this to prove a specific (encrypted) leaf is under
        a root the authority has anchored -- WITHOUT the authority ever seeing
        the leaf's plaintext. ``proof.root_hash`` should equal an anchored root.
        """
        return self._crypto.merkle_proof(leaf_hashes, index)

    def verify_inclusion_ledger(
        self, proof: MerkleProof, anchored_root_hash: str | None = None
    ) -> bool:
        """Verify a TENANT-ledger Merkle inclusion proof (engine-compatible Merkle semantics).

        If ``anchored_root_hash`` is given, also bind the proof to that exact
        root (so a valid proof under a *different* tree is rejected).
        """
        if not self._crypto.verify_merkle_proof(proof):
            return False
        return not (anchored_root_hash is not None and proof.root_hash != anchored_root_hash)

    # --- accessors ---------------------------------------------------------
    def authority_pubkey(self) -> bytes:
        return self._attestor.authority_pubkey()

    @property
    def attestor(self) -> AttestorService:
        return self._attestor

    @property
    def receipt_issuer(self) -> str:
        """The ``iss`` signed into every new COSE Receipt."""
        return self._receipt_issuer or self._attestor.key_id
