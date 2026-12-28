# Verifying a signed tree head

`GET /anchor/sth` returns the witness's latest signed tree head (STH) as JSON. This page states
the exact bytes its signature covers and where to find the key, so you can check it without
reading this repository's code. A worked example with a real head from the hosted witness is in
[`testdata/sth-golden.json`](../testdata/sth-golden.json).

The signature is not the RFC 6962 `TreeHeadSignature` structure and is not a signed note. It is
an Ed25519 signature over a small JSON object, as below.

## The response

```json
{
  "tree_size": 65610,
  "root_hash": "2874c896f9d956426315319589bd460e67fff09cfe99bed81cfb2fa7d6e3dd52",
  "timestamp": "2026-12-05T05:41:13.669654Z",
  "signature": {
    "signature": "d691870cacceb1ec79802bbb944c16e4f5a1fbf3fee557d42e277936d8e659c77ed5282a82e867e47c6f9be97bc8a755029c4d2a7219bbc9a38012c1c6657606",
    "key_id": "19a9ab3e02fad55c",
    "alg": "ed25519",
    "created_at": "2026-12-05T05:41:13.669943Z"
  }
}
```

- `root_hash` is the lowercase hex of the RFC 9162 Merkle tree hash of the log at `tree_size`.
- `signature.signature` is the hex of a 64-byte Ed25519 signature.
- `signature.key_id`, `signature.alg` and `signature.created_at` are not signed.

## The signed bytes

The signature covers the UTF-8 bytes of this JSON object, with keys in sorted order and no
whitespace (separators `,` and `:`):

```
{"root_hash":"<root_hash>","timestamp":"<timestamp>","tree_size":<tree_size>}
```

- `root_hash` is the response's string, unchanged.
- `tree_size` is the response's integer, written in decimal without quotes.
- `timestamp` is the response's `timestamp` with its trailing `Z` replaced by `+00:00`. The
  digits are unchanged: the fraction has as many digits as the response shows, and a time on a
  whole second has no fraction in either form. A witness that returns `signed_timestamp` gives
  this string there; it is not signed itself, and it is absent from a witness running an
  earlier release (and from the golden), where you rewrite `timestamp` as above.

For the response above, the signed bytes are exactly:

```
{"root_hash":"2874c896f9d956426315319589bd460e67fff09cfe99bed81cfb2fa7d6e3dd52","timestamp":"2026-12-05T05:41:13.669654+00:00","tree_size":65610}
```

Signing the `Z` form, adding the `signature` member, or adding whitespace gives different bytes,
and the signature will not verify over them.

## The key

Resolve the key from the witness you mean to check, by its own HTTPS name, never from a link or
document that came with the head: whoever could swap the head could swap the key too. Pinning the
key once and reusing it is better still.

1. Fetch `/.well-known/did.json` from that witness, for example
   `https://witness.agentactioncapsule.org/.well-known/did.json`.
2. Take the entry in `verificationMethod` whose `id` ends in `#<key_id>`, here
   `did:web:witness.agentactioncapsule.org#19a9ab3e02fad55c`.
3. Its `publicKeyJwk` has `kty` `OKP` and `crv` `Ed25519`; decode `x` from unpadded base64url
   (add `=` padding back before decoding in libraries that need it) to get the raw 32-byte
   public key.
4. Check the key: `key_id` is the first 16 hex characters of SHA-256 over those 32 bytes.

`GET /anchor/authority-pubkey` gives the same key as `pubkey_hex`, with its `key_id`.

After a key rotation the DID document may list only the new key. A head signed before the
rotation then names a `key_id` the document no longer has; use a key you pinned before the
rotation. The witness does not yet publish a separate history of retired keys.

A valid signature shows that the key signed these three values. It does not show that the head
is the latest one: compare `timestamp` with the time you fetched it, and check consistency
between heads you have seen (below).

## Example in Python

`verify_sth` checks one `/anchor/sth` response against a DID document, using only the rule on
this page. It needs the `cryptography` package (`pip install cryptography`).

```python
import base64, hashlib, json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def verify_sth(sth: dict, did: dict) -> bytes:
    """Raise if sth's signature does not verify; return the signed bytes."""
    key_id = sth["signature"]["key_id"]
    (method,) = [m for m in did["verificationMethod"] if m["id"].endswith("#" + key_id)]
    jwk = method["publicKeyJwk"]
    if (jwk["kty"], jwk["crv"]) != ("OKP", "Ed25519"):
        raise ValueError("not an Ed25519 key")
    raw = base64.urlsafe_b64decode(jwk["x"] + "=" * (-len(jwk["x"]) % 4))
    if hashlib.sha256(raw).hexdigest()[:16] != key_id:
        raise ValueError("key_id does not match the key")
    if not sth["timestamp"].endswith("Z"):
        raise ValueError("timestamp is not in UTC with a trailing Z")
    signed = json.dumps(
        {"root_hash": sth["root_hash"], "timestamp": sth["timestamp"][:-1] + "+00:00", "tree_size": sth["tree_size"]},
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    Ed25519PublicKey.from_public_bytes(raw).verify(bytes.fromhex(sth["signature"]["signature"]), signed)
    return signed
```

`verify` raises `InvalidSignature` if the bytes or the key are wrong; the checks before it raise
`ValueError`. To check the golden offline:

```python
golden = json.load(open("testdata/sth-golden.json"))
verify_sth(golden["sth"], {"verificationMethod": [golden["public_key"]["verification_method"]]})
```

To check the hosted witness now:

```python
import json, urllib.request

base = "https://witness.agentactioncapsule.org"
sth = json.load(urllib.request.urlopen(base + "/anchor/sth"))  # HTTP 503 while the log is empty
did = json.load(urllib.request.urlopen(base + "/.well-known/did.json"))
verify_sth(sth, did)
print("verified", sth["tree_size"], sth["root_hash"])
```

## Where else this rule is published

`GET /transparency/registration-policy` states the same rule under `signed_tree_heads`, with how
to check a consistency proof between two heads (`GET /anchor/consistency-proof`) and how to bind
a receipt's root to a head. A witness that runs a release from before that section was added
returns the policy without it; the signed bytes are the same.

## The golden

[`testdata/sth-golden.json`](../testdata/sth-golden.json) holds the response above, the
verification method that signed it, the raw key in hex, and the signed bytes as a string. It
shows the rule and verifies with `verify_sth` above even after a key rotation, since it carries
its own key. To trust that key, match its `key_id` against the witness's DID document or a key you
pinned, as above. The
test `packages/tests/test_sth_golden.py` runs `verify_sth` from this page on it, and checks it
and a fresh head from a test instance of the service with an independent reconstruction that
reads only the published rule.
