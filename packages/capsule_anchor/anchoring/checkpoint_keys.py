# SPDX-License-Identifier: Apache-2.0
"""Checkpoint key rules shared by registration, enrollment and signed reads.

CLL -03 "Signature Algorithms and Key Identifiers": an Ed25519 ``kid`` is the
raw public key; an ML-DSA ``kid`` is the RFC 9679 SHA-256 thumbprint of the
COSE_Key ``{1: 7 (AKP), 3: alg, -1: pub}`` (RFC 9964), so the public key has to
reach the witness some other way: pinned for an enrolled submitter, else sent
in the ``Checkpoint-Key`` request header.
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


def ml_dsa_thumbprint(alg: int, public_key: bytes) -> bytes:
    """The ``kid`` of an ML-DSA public key (CLL -03, default profile)."""
    cose_key = {1: 7, 3: alg, -1: public_key}
    return hashlib.sha256(cbor2.dumps(cose_key, canonical=True)).digest()


def ml_dsa_public_key(alg: int, public_key: bytes):
    """The ``cryptography`` key object; ``ValueError`` if it is not one."""
    from cryptography.hazmat.primitives.asymmetric import mldsa

    if len(public_key) != ML_DSA_SIZES[alg][0]:
        raise ValueError(f"public key length does not fit COSE algorithm {alg}")
    cls = mldsa.MLDSA65PublicKey if alg == ALG_ML_DSA_65 else mldsa.MLDSA87PublicKey
    return cls.from_public_bytes(public_key)
