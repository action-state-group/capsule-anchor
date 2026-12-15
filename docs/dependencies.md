# Runtime dependencies and licences

Snapshot: capsule-anchor `1aed757` (base of the capsule-anchor#188 change), installed clean
with `pip install .` and `pip install ".[postgres]"` on Python 3.12. Counts exclude
development-only dependencies (the `dev` extra: pytest, pytest-cov, ruff). Licences are read
from the installed package metadata.

| Repository | Python: direct runtime | Python: distributions in a clean install |
|---|---|---|
| capsule-anchor | 9 (fastapi, opentelemetry-api, uvicorn[standard], pydantic, cryptography, httpx, cbor2, scitt-cose, checkpointed-local-log); 1 more in the optional `postgres` extra (psycopg[binary]) | 30 (32 with the `postgres` extra) |

capsule-anchor has no Rust, Go or TypeScript code. `opentelemetry-api` is declared only to bound
FastAPI's own dependency (`pyproject.toml`); capsule-anchor does not import it.

| Dependency | Role | Licence |
|---|---|---|
| fastapi, starlette, uvicorn, h11, httptools, uvloop, watchfiles, websockets, click, anyio, idna, python-dotenv, PyYAML | HTTP server and framework | MIT; BSD-3-Clause |
| pydantic, pydantic_core, annotated-types, annotated-doc, typing-inspection, typing_extensions | Request and response models | MIT; PSF-2.0 |
| cbor2 | CBOR encoding for COSE, receipts and SCRAPI responses | MIT |
| scitt-cose | COSE_Sign1 verification and RFC 9162 receipts | Apache-2.0 |
| checkpointed-local-log | The CLL checkpoint verification math | Apache-2.0 |
| agent-action-capsule (via checkpointed-local-log) | Shared neutral spec core; not imported by capsule-anchor | BSD-3-Clause AND Apache-2.0 |
| cryptography, cffi, pycparser | Ed25519 and ML-DSA signatures, hashing | Apache-2.0 OR BSD-3-Clause; MIT-0; BSD-3-Clause |
| httpx, httpcore, certifi | HTTP client (RFC 3161 timestamps, the public-log rail) | BSD-3-Clause; MPL-2.0 (certifi) |
| opentelemetry-api | Bounds FastAPI's own dependency | Apache-2.0 |
| psycopg, psycopg-binary (optional `postgres` extra) | Durable Postgres log storage | LGPL-3.0-only |

Two licences are not permissive: certifi (MPL-2.0) and the optional psycopg (LGPL-3.0-only). Both
are used as installed libraries, unmodified, and nothing is vendored.
