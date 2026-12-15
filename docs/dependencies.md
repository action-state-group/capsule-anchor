# Runtime dependencies and licences

Snapshot: capsule-anchor as of the capsule-anchor#188 change (parent `1aed757`, with its
countersign module and direct `agent-action-capsule` dependency removed), installed clean with
`pip install .` and `pip install ".[postgres]"` on Python 3.12 (macOS arm64; the shipped service runs on Linux, whose wheels may bundle other native libraries, so re-run the install on Linux before relying on the native-library row). Resolved versions:
fastapi 0.168.1, uvicorn 0.57.0, pydantic 2.14.4, cryptography 51.0.1, httpx 0.29.0, cbor2 6.3.0,
scitt-cose 0.6.0, checkpointed-local-log 0.14.0, opentelemetry-api 1.46.1, psycopg 3.3.10. Counts exclude
development-only dependencies (the `dev` extra: pytest, pytest-cov, ruff). Licences are read
from the installed package metadata.

| Repository | Python: direct runtime | Python: distributions in a clean install |
|---|---|---|
| capsule-anchor | 9 (fastapi, opentelemetry-api, uvicorn[standard], pydantic, cryptography, httpx, cbor2, scitt-cose, checkpointed-local-log); 1 more in the optional `postgres` extra (psycopg[binary]) | 30 (32 with the `postgres` extra) |

The shipped service is Python only; the sole other source is one Go test-vector generator under
`packages/tests/vectors/`, which is not part of the wheel. `opentelemetry-api` is declared only to bound
FastAPI's own dependency (`pyproject.toml`); capsule-anchor does not import it.

| Dependency | Role | Licence |
|---|---|---|
| fastapi, starlette, uvicorn, h11, httptools, uvloop (wheel ships Apache-2.0 and MIT licences), watchfiles, websockets, click, anyio, idna, python-dotenv, PyYAML | HTTP server and framework | MIT; BSD-3-Clause |
| pydantic, pydantic_core, annotated-types, annotated-doc, typing-inspection, typing_extensions | Request and response models | MIT; PSF-2.0 |
| cbor2 | CBOR encoding for COSE, receipts and SCRAPI responses | MIT |
| scitt-cose | COSE_Sign1 verification and RFC 9162 receipts | Apache-2.0 |
| checkpointed-local-log | The CLL checkpoint verification math | Apache-2.0 |
| agent-action-capsule (via checkpointed-local-log) | Shared neutral spec core; not imported by capsule-anchor | BSD-3-Clause AND Apache-2.0 |
| cryptography, cffi, pycparser | Ed25519 and ML-DSA signatures, hashing | Apache-2.0 OR BSD-3-Clause; MIT-0; BSD-3-Clause |
| httpx, httpcore, certifi | HTTP client (RFC 3161 timestamps, the public-log rail) | BSD-3-Clause; MPL-2.0 (certifi) |
| opentelemetry-api | Bounds FastAPI's own dependency | Apache-2.0 |
| psycopg, psycopg-binary (optional `postgres` extra) | Durable Postgres log storage | LGPL-3.0-only |
| Native libraries inside the macOS arm64 `psycopg-binary` 3.3.10 wheel: libpq, libssl and libcrypto (OpenSSL 3), libldap and liblber (OpenLDAP), libkrb5, libgssapi_krb5, libk5crypto, libkrb5support and libcom_err (MIT Kerberos) | Postgres client and its TLS, LDAP and GSSAPI support | PostgreSQL licence (libpq); Apache-2.0 (OpenSSL 3); OpenLDAP Public License; MIT-style (MIT Kerberos). The wheel carries one licence file (`LICENSE.txt`); the Linux wheels bundle their own set, so list them again from the wheel you ship. |

Two licences are not permissive: certifi (MPL-2.0) and psycopg (LGPL-3.0-only; optional in `pyproject.toml`, but the Dockerfile installs it with the `postgres` extra). Both
are used as installed libraries, unmodified, and nothing is vendored.
