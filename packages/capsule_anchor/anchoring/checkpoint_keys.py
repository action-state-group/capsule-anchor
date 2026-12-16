# SPDX-License-Identifier: Apache-2.0
"""Checkpoint key rules shared by registration, enrollment and signed reads.

CLL -03 "Signature Algorithms and Key Identifiers": an Ed25519 ``kid`` is the
raw public key; an ML-DSA ``kid`` is the RFC 9679 SHA-256 thumbprint of the
COSE_Key ``{1: 7 (AKP), 3: alg, -1: pub}`` (RFC 9964), so the public key has to
reach the witness some other way: pinned for an enrolled submitter, else sent
in the ``Checkpoint-Key`` request header.

CLL -05: the CNSA 2.0 profile (ML-DSA-87 only) takes the SHA-384 thumbprint
(48 bytes) and its log is an MMR_SHA384 log, so the length of the ``kid`` also
names the hash of the whole log: 32 bytes SHA-256, 48 bytes SHA-384. One hash per
log; a checkpoint that mixes the two is refused.
"""

from __future__ import annotations

import base64
import hashlib
import re

import cbor2

ALG_EDDSA = -8
ALG_ED25519 = -19
ALG_ML_DSA_65 = -49
ALG_ML_DSA_87 = -50

#: ML-DSA code point -> (public key bytes, signature bytes) (RFC 9964 Table 1).
ML_DSA_SIZES = {ALG_ML_DSA_65: (1952, 3309), ALG_ML_DSA_87: (2592, 4627)}

#: The request header carrying an ML-DSA public key: unpadded base64url.
KEY_HEADER = "Checkpoint-Key"

_B64URL = re.compile(r"[A-Za-z0-9_-]+")
# Unpadded base64url length of each accepted public key.
_KEY_HEADER_LENGTHS = {(size * 4 + 2) // 3 for size, _ in ML_DSA_SIZES.values()}


#: The log hash a thumbprint ``kid`` of that many bytes names (CLL -05).
HASH_BY_KID_LEN = {32: "sha256", 48: "sha384"}
#: Node value size of each log hash, in bytes.
DIGEST_LEN = {"sha256": 32, "sha384": 48}


def log_hash_for_key(alg: int | None, kid_len: int) -> str:
    """The hash of the log whose checkpoint is signed under ``alg`` with a ``kid`` of
    ``kid_len`` bytes: SHA-384 only for the CNSA 2.0 profile (ML-DSA-87, a 48-byte
    thumbprint), else SHA-256."""
    return "sha384" if alg == ALG_ML_DSA_87 and kid_len == DIGEST_LEN["sha384"] else "sha256"


def decode_key_header(values: list[str]) -> bytes | None:
    """The submitted public key, ``None`` if the header is absent, or
    ``ValueError`` for a repeated or wrongly encoded or sized header."""
    if not values:
        return None
    if len(values) != 1:
        raise ValueError(f"send exactly one {KEY_HEADER} header")
    value = values[0].strip()
    if len(value) not in _KEY_HEADER_LENGTHS or not _B64URL.fullmatch(value):
        raise ValueError(
            f"{KEY_HEADER} must be an ML-DSA-65 or ML-DSA-87 public key in unpadded base64url"
        )
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def ml_dsa_thumbprint(alg: int, public_key: bytes, hash_name: str = "sha256") -> bytes:
    """The ``kid`` of an ML-DSA public key: the SHA-256 thumbprint of CLL -03's
    default profile, or the SHA-384 one of the CNSA 2.0 profile (``hash_name``)."""
    cose_key = {1: 7, 3: alg, -1: public_key}
    return hashlib.new(hash_name, cbor2.dumps(cose_key, canonical=True)).digest()


def ml_dsa_public_key(alg: int, public_key: bytes):
    """The ``cryptography`` key object; ``ValueError`` if it is not one."""
    from cryptography.hazmat.primitives.asymmetric import mldsa

    if len(public_key) != ML_DSA_SIZES[alg][0]:
        raise ValueError(f"public key length does not fit COSE algorithm {alg}")
    cls = mldsa.MLDSA65PublicKey if alg == ALG_ML_DSA_65 else mldsa.MLDSA87PublicKey
    return cls.from_public_bytes(public_key)
