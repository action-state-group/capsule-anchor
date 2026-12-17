# Key Management and Rotation

## The authority key

capsule-anchor's Ed25519 authority key is the existential asset of the transparency
log. Every COSE Receipt, Signed Tree Head (STH), and countersigned root is signed with
it. The key must be:

1. **Stable** — it must never change without a documented rotation (see below).
2. **Non-ephemeral** — the service refuses to start without a configured key
   (`CAPSULE_ANCHOR_INSECURE_EPHEMERAL_KEY=1` is a dev-only escape hatch).
3. **Out of the image** — never baked into a Docker image or committed to the repo.

The key is a 32-byte Ed25519 seed, hex-encoded, stored in Secret Manager and injected
via the `CAPSULE_ANCHOR_SIGNING_KEY` environment variable at container start.

## ML-DSA Receipt keys (capsule-anchor#201)

Two optional extra signing keys let the witness issue post-quantum Receipts so a record can be
re-anchored (AAC -07, Cross-algorithm re-anchoring). They are independent of the Ed25519 authority key
above, which still signs every default Receipt, Signed Tree Head and countersigned root.

| Key | COSE alg | Signs | `kid` | Seed env (or `_FILE` for a mounted secret) |
|---|---|---|---|---|
| ML-DSA-65 | -49 | a Receipt whose registration sends `Receipt-Alg: ML-DSA-65` | SHA-256 COSE Key Thumbprint, 32 bytes | `CAPSULE_ANCHOR_RECEIPT_MLDSA65_KEY` |
| ML-DSA-87 | -50 | the Receipt of a CNSA 2.0 checkpoint, always | SHA-384 COSE Key Thumbprint, 48 bytes | `CAPSULE_ANCHOR_RECEIPT_MLDSA87_KEY` |

Each is a 32-byte seed, hex, generated and stored like the Ed25519 seed (`python3 -c "import os;
print(os.urandom(32).hex())"`, then Secret Manager). With neither set the witness behaves as before; with only
the -49 key, a CNSA 2.0 checkpoint is refused (501) rather than receipted under another algorithm, and the
reverse for an opt-in. A malformed seed stops startup. `GET /.well-known/scitt-keys` serves each key as an AKP
COSE Key, and `GET /transparency/registration-policy` lists them under `receipts.key.ml_dsa`.

### Rotating or withdrawing an ML-DSA Receipt key

Follow the Ed25519 steps below, with the ML-DSA seed variable, and append the outgoing key to the retired-keys
file in this form (`kid_hex` is the thumbprint a Receipt carries, from `receipts.key.ml_dsa`; `alg` marks the
entry as ML-DSA):

```json
[{"alg": -49, "kid_hex": "<the outgoing key's kid, hex>", "public_key_hex": "<its public key, hex>", "withdrawn": false}]
```

A Receipt signed before the rotation names the old thumbprint and resolves through this file. With
`"withdrawn": true`, `GET /entries/{id}` (`?alg=ML-DSA-65` for the ML-DSA-65 Receipt) returns the Receipt
re-signed under the same algorithm by the key signing now, at the same leaf and `iat`; if the witness has no key
for that algorithm the answer is 503 and nothing is signed.

## Current production path (GCP Secret Manager)

```
Secret Manager: capsule-anchor-signing-key
  └── value: <64-hex-char Ed25519 seed>
        ↓ injected by Cloud Run at container start
Cloud Run: CAPSULE_ANCHOR_SIGNING_KEY=<seed>
        ↓ read by load_signing_key() in signing_key.py
StaticKeyProvider in-process signer
```

The private key is in memory only while the process runs. It is never written to disk
or logged.

### Generating the initial key

```bash
python3 -c "import os; print(os.urandom(32).hex())"
# → store the output in Secret Manager, never anywhere else
```

## Key rotation

Rotation does **not** invalidate historical receipts. Each COSE Receipt carries a
`key_id` (the first 16 hex characters of `sha256(public_key)`, NOT the raw public
key bytes -- see `StaticKeyProvider.active_key_id()`) in the `Signature` structure.
Verifiers use the `key_id` to look up the correct public key for verification. Every
surface that publishes a `key_id` (`/health`, `/anchor/authority-pubkey`,
`/.well-known/did.json`) MUST derive it the same way, or a verifier looking up a key
by `key_id` will fail to find it even though the underlying key is correct
(regression: `[anchor-sth-key-mismatch]`).

### Rotation procedure

1. **Generate a new seed** and store it as a new Secret Manager version:
   ```bash
   python3 -c "import os; print(os.urandom(32).hex())" | \
     gcloud secrets versions add capsule-anchor-signing-key --data-file=- --project=PROJECT_ID
   ```

2. **Redeploy** pointing at the new version (or `latest`):
   ```bash
   gcloud run services update capsule-anchor \
     --region=us-central1 \
     --update-secrets=CAPSULE_ANCHOR_SIGNING_KEY=capsule-anchor-signing-key:latest \
     --project=PROJECT_ID
   ```
   Receipts issued after this redeploy carry the new `key_id`. The old version of the
   secret can be kept in Secret Manager for reference.

3. **Publish the new public key.** After rotation, `GET /.well-known/did.json` returns
   the new key. Monitors and verifiers that resolve the DID document at verify-time
   automatically pick up the new key. Verifiers that pinned the old public key must
   update their pin.

### Historical receipt verification after rotation

Old receipts (issued before the rotation) carry the **old** `key_id` and are signed
with the old key. They remain verifiable as long as the verifier knows the old public
key. Two approaches:

**Option A — DID document history (recommended):** Implement a `verificationMethod`
history in `/.well-known/did.json` listing all active and retired public keys. The
verifier uses the `key_id` in the receipt to select the correct key. This is the
standard `did:web` approach.

**Option B — Out-of-band distribution:** Publish old public keys in the repository
`CHANGELOG.md` or a `keys/` directory, with the `key_id`, the raw hex public key, and
the rotation date. Verifiers can retrieve the key out-of-band.

The current service implements a single-key `/.well-known/did.json`. When a rotation
occurs, update the DID document to include the retired key as a historical
`verificationMethod` entry before removing it from the active set.

## GCP Cloud KMS path (future — for production with hardware custody)

The `contracts.protocols.KeyProvider` interface is the seam for KMS/HSM integration.
A `GcpKmsKeyProvider` would:

1. Construct an `AsymmetricSigner` from Cloud KMS (`cloudkms.googleapis.com`).
2. Route all `sign()` calls to the KMS API — the private key bytes never enter the
   process.
3. Pass the provider to `AttestorService(key_provider=GcpKmsKeyProvider(...))`.

The `StaticKeyProvider` (current production) is the software floor; a KMS provider
is the production ceiling when regulatory or audit requirements call for it.

```python
# Sketch — not yet implemented in this repo
class GcpKmsKeyProvider:
    def __init__(self, key_name: str):
        # key_name: "projects/.../cryptoKeyVersions/..."
        from google.cloud import kms
        self._client = kms.KeyManagementServiceClient()
        self._key_name = key_name

    def sign(self, payload: bytes, key_id=None):
        digest = hashlib.sha256(payload).digest()
        resp = self._client.asymmetric_sign(
            name=self._key_name,
            digest={"sha256": digest},
        )
        return Signature(key_id=self.active_key_id(), signature=resp.signature.hex())

    def public_key(self, key_id=None) -> bytes:
        resp = self._client.get_public_key(name=self._key_name)
        # parse PEM → raw bytes
        ...
```

To wire it in, replace `StaticKeyProvider(loaded)` in `app.py` with
`GcpKmsKeyProvider(os.environ["CAPSULE_ANCHOR_KMS_KEY_NAME"])` and remove
`CAPSULE_ANCHOR_SIGNING_KEY` from the Cloud Run secrets.

### Serving retired keys through SCRAPI

`GET /.well-known/scitt-keys` and `GET /.well-known/scitt-keys/{kid}` (SCRAPI, draft-ietf-scitt-scrapi-11
section 2.1 and 2.2) serve the key signing now and every retired key listed in the JSON file named by
`CAPSULE_ANCHOR_RETIRED_KEYS_FILE`. At each rotation, before step 2, append the outgoing key:

```json
[{"kid": "<the outgoing key_id>", "public_key_hex": "<the outgoing 32-byte public key, hex>"}]
```

Read both from `GET /anchor/authority-pubkey` on the old deployment. Keep the JSON in Secret Manager
like the signing key, mount it into the new revision (`--update-secrets=/etc/capsule-anchor/retired-keys.json=<secret>:latest`)
and set `CAPSULE_ANCHOR_RETIRED_KEYS_FILE=/etc/capsule-anchor/retired-keys.json` in the same
`gcloud run services update` that points `CAPSULE_ANCHOR_SIGNING_KEY` at the new version (step 2). A Receipt signed before the rotation
carries the old `kid`; with the key in this file it resolves there, so `GET /entries/{id}` and the key
resources stay consistent. A malformed file stops startup.

#### Withdrawing a retired key

If a retired key is no longer trusted (suspected compromise), add `"withdrawn": true` to its entry:

```json
[{"kid": "<the retired key_id>", "public_key_hex": "<its public key, hex>", "withdrawn": true}]
```

`withdrawn` is an optional boolean; an entry without it behaves as before, and a non-boolean value stops
startup. The key stays in both key resources, so Receipts it signed still verify. This does not revoke the key: the key resources do not show that it is withdrawn, so a Receipt forged with a stolen key also verifies for anyone who accepts that key. Tell your relying parties to stop accepting it and to fetch a fresh Receipt from `GET /entries/{id}`. For
a plain registration whose stored Receipt names a withdrawn key, `GET /entries/{id}` now returns the Receipt
re-signed by the key signing now (draft-ietf-scitt-scrapi-11 section 2.1: a relying party "can request" a fresh
Receipt for the same Signed Statement at the same position). It is the same leaf and the same inclusion proof;
nothing is appended. The Receipt keeps its original `iat` (the registration time; section 2.1 does not say, so
this is this service's rule), and carries the current `kid` and the current issuer (`iss`). A checkpoint receipt
is never served, withdrawn or not. If the stored Receipt does not match its leaf, or its old signature does not
verify under the withdrawn key, the answer is 503 and nothing is signed. Restart the service after editing the file.
