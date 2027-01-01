# Operator Guide — Running a Witness

A witness is one node in a plurality. The trust story for a transparency log is not
"one trusted operator" — it is math plus independently operated witnesses. This guide
tells you how to stand up and run your own.

---

## 1. What a witness is

A witness is a SCITT Transparency Service (RFC 9943) that issues
[RFC 9162](https://www.rfc-editor.org/rfc/rfc9162) COSE Receipts over a
Certificate-Transparency Merkle tree. When a log submitter sends it a checkpoint or
a signed statement, the witness:

1. Verifies the submission's Ed25519 signature (it never signs something it
   could not verify).
2. Appends a content-addressed entry to its own append-only CT log.
3. Returns a COSE Receipt — a `COSE_Sign1` carrying an RFC 9162 inclusion proof,
   signed by the witness's stable Ed25519 authority key.

A receipt proves that a given entry was in the witness's log at a specific tree size.
The proof is mathematical: a verifier recomputes the Merkle root from the audit path
and checks the signature, without contacting the witness again. It does not establish
a witness-observed time: the receipt signs the log root, not a clock.

**Plurality is the trust story.** A single witness, however well-operated, is
self-attested to a relying party outside its operator's trust domain. Two or more
independently operated witnesses that have each issued a receipt for the same
checkpoint give a relying party cryptographic evidence from multiple parties who
could not have colluded undetected — that is the meaningful transparency guarantee.
A witness is one row in an alphabetical directory; any conforming Transparency Service can
take its place.

### Registration Policy

RFC 9943 has no role named "witness". In its terms, a witness is a Transparency Service,
a checkpoint is a Signed Statement whose payload is a log head, the checks the witness
runs before it signs are its Registration Policy, and what it returns is a Receipt. RFC
9943 requires a Transparency Service to publish its Registration Policy. This section is
that publication for the checkpoint paths.

**`POST /checkpoints`.** A checkpoint is registered only if all of these hold:

1. **Shape.** The body is a CLL checkpoint (a `CheckpointRecord`, in its JSON or COSE
   form). Anything else is refused (400). A COSE checkpoint is read in the wire form of
   `draft-mih-scitt-checkpointed-local-log-03` (no `content_type`, `commitment` and
   `prev_commitment` as concatenated peaks, a bstr `consistency_proof`) or in the form of earlier revisions (`content_type`
   `application/cll-checkpoint+cbor`, CBOR peak
   arrays, a CBOR-map proof). A log is (`iss`, `sub`) with `sub` constant
   (`draft-mih-scitt-checkpointed-local-log-03`): any `sub` other than `iss` and the pre-02
   `iss#<log_size>` names a log of its own, whose state is kept per log, while enrollment and the
   rate limit stay with `iss`. An empty log (`log_size` 0, zero-length commitments, no proof) is
   accepted. Refused on purpose: `iss#<M>` with `M` other than `log_size` (it is not constant);
   no `sub` or an empty one; U+001F in `iss`; U+0000 (NUL) in `iss`, `sub` or the `issued_at` claim,
   which Postgres text cannot hold, so every store refuses it; in the JSON wire form, U+0000 (NUL)
   or a lone surrogate in `log_id`, `key_id` or `timestamp`; for a `sub` outside `iss`, `iss#<log_size>` and
   `iss/logs/<N>`, a control character in `iss` or `sub`, a `sub` over 256 bytes of UTF-8,
   or one that is not a CBOR text string; an empty log of an enrolled foreign accumulator; `log_size` 0 in
   the JSON wire form. Whatever the `sub` of a COSE checkpoint, a `log_id` over 1024 bytes of UTF-8 is refused: it is
   a database index key, and this is an acceptance limit of this witness, not of the draft. A log
   already held under a longer `log_id` takes no new COSE checkpoint (the JSON wire form, whose
   `log_id` you set at enrollment, is unchanged); its stored rows and read-back are
   unchanged. There is no cap on the number of distinct `sub`s per `iss`: an unenrolled
   `iss` costs nothing to make, so such a cap would bound nothing. Stored logs grow with the
   checkpoints accepted, which the rate limits slow but do not cap. For a log that is not an
   enrolled foreign accumulator, both sizes must be complete MMR sizes and `commitment` and
   `prev_commitment` must have the number of peaks of `log_size` and `prev_size`
   (capsule-anchor#171). A checkpoint in the -03 encoding must carry a proof exactly when
   `0 < prev_size < log_size`, and the proof must take `prev_commitment` to `commitment`
   (checks 6 to 8), whether or not this witness knows the log; a `leaf_count` claim must be the
   entry count of `log_size` (check 5).
2. **Signature.** An Ed25519 signature (COSE `-8` or `-19`) verifies under the
   checkpoint's own `key_id`. An ML-DSA-65 or ML-DSA-87 signature (`-49`, `-50`, COSE form
   only) verifies under the public key sent in the `Checkpoint-Key` request header (unpadded
   base64url), whose SHA-256 key thumbprint must be the statement's `kid`; the CNSA 2.0
   profile (ML-DSA-87 only) takes the SHA-384 thumbprint, a 48-byte `kid`. For an enrolled
   `log_id` (see the appendix) the signature verifies under the key pinned for that
   `log_id`, and a `Checkpoint-Key` that differs from it is refused. Otherwise it is
   refused (401; 400 when an unenrolled ML-DSA checkpoint sends no usable key). The length of
   the `kid` also names the hash of the whole log (CLL -05): 32 bytes is an MMR_SHA256 log,
   48 bytes (CNSA 2.0) an MMR_SHA384 log, with 48-byte peaks, a SHA-384 fold and consistency
   proof, and a commitment only in the concatenated-peaks form. A checkpoint that mixes the
   two hashes is refused (400), and so is one for a `log_id` whose last accepted checkpoint is
   over the other hash (409 for an enrolled `log_id`; 403 `log_key_mismatch` for an unenrolled
   one, whose `kid` changes with the hash): a producer that moves to the CNSA 2.0 profile starts a new log
   with a new `log_id`.
3. **Consistency.** For a `log_id` this witness already knows, a checkpoint that carries a
   `consistency_proof` must (a) name, as `prev_size`/`prev_root`, exactly the size and root
   of the last checkpoint this witness accepted for that `log_id`, and (b) carry a proof
   that verifies as extending that state. If either fails it is refused (409): nothing is
   appended and nothing is signed. A checkpoint in the -03 encoding is always held to (a),
   with or without a proof, because the log it names must have moved on from that state.
4. **Proof required (native logs).** For a native CLL log (see the table below), every
   checkpoint after the first one this witness accepted for its `log_id` must carry a
   `consistency_proof`, except one whose log did not grow (`prev_size` equal to `log_size`) and
   one that grows from the empty log (`prev_size` 0 in the -03 encoding), which have no proof to
   carry and are checked against the state alone. Under `CAPSULE_ANCHOR_REQUIRE_CONSISTENCY_PROOF=enforce`, one that
   does not is refused (409, `code: consistency_proof_required`). A node that lost its local
   log state cannot prove it extends what this witness accepted, so it must start a new
   `log_id`; the refusal says so. The setting is `enforce` by default. Under `warn` the checkpoint is
   registered, graded `registered`, and the witness logs that `enforce` would have refused
   it. `off` registers it without the warning. The hosted witness,
   `witness.agentactioncapsule.org`, is configured with `enforce`; for any instance,
   `consistency_proof.policy` in `GET /transparency/registration-policy` is authoritative.

A `log_id` this witness has never seen registers without the consistency check
(`first-seen`: there is nothing yet to be consistent with). A proof-less checkpoint that
step 4 lets through (a foreign accumulator, any JSON-wire submitter, or a native log under
`warn` or `off`) is graded
`registered`. Only a checkpoint that passed step 3 is graded `continuity-witnessed`.

What step 4 applies to depends on the submitter's accumulator:

| Accumulator | Wire form | Proof after the first checkpoint | Grade |
|---|---|---|---|
| Native CLL MMR, not enrolled | COSE | Required under `enforce` | none (`continuity_grade` only) |
| Native CLL MMR, enrolled `native_mmr` | COSE | Required under `enforce` | `mmr-verified` |
| Native CLL MMR, enrolled `native_mmr` | JSON | Never required (the JSON wire form carries no proof) | `mmr-verified` |
| Foreign, enrolled `foreign` | COSE or JSON | Never required. This witness cannot verify a foreign accumulator, so it sends no proof | `observed-only` |

**`mmr-checkpoint` statements on `/transparency/register-statement`.** A Signed Statement
whose payload declares `"artifact_type": "mmr-checkpoint"` must be well-formed (400
otherwise). This path carries no previous root and no `consistency_proof`, and it shares
the last-accepted checkpoint per `log_id` with `POST /checkpoints`. For a `log_id` this
witness has never seen, the checkpoint registers (`first-seen`). For a known `log_id` it is
refused under every policy (409), with a message that points to `POST /checkpoints` and
names no size or root: its `key_id` is a label nothing verifies, so it cannot show that a
later checkpoint comes from the log's owner (capsule-anchor#110).

Resubmitting a checkpoint already registered returns its original Receipt in every mode.

A Receipt is Ed25519 unless the registration asks for ML-DSA-65 with `Receipt-Alg: ML-DSA-65` (needs the
ML-DSA-65 key), and a CNSA 2.0 checkpoint's Receipt is always ML-DSA-87 (needs the ML-DSA-87 key; refused with
501 without it). See the README and [`deploy/KEY-MANAGEMENT.md`](deploy/KEY-MANAGEMENT.md).

**Who may submit.** Outside the enrolled-submitter allowlist, any key may register the
FIRST checkpoint for a `log_id`; that key then owns it. A later `POST /checkpoints`
checkpoint for the `log_id` signed by any other key is refused (403,
`code: log_key_mismatch`), naming no size, root or time, and an unenrolled log cannot change
its key: a log with a new key starts a new `log_id` or enrolls. Ownership is first come, so
keep a `log_id` to yourself, or enroll it, until its first checkpoint is accepted; if
another key took it first, start a new `log_id` or enroll.

**Limits on `/transparency/register-statement`.** A statement not yet registered is refused
(400), with nothing written, when its CWT `sub` is over 1024 bytes of UTF-8 or contains U+0000
(NUL), or when it is an `mmr-checkpoint` statement whose `log_id` is over that limit, or whose `log_id`,
`key_id` or `timestamp` contains U+0000 (NUL). One accepted before these limits still returns its receipt when resubmitted. That route's lookup,
`GET /transparency/statements?subject=`, also refuses (400) a `subject` that contains U+0000 (NUL).
`/transparency/registration-policy` publishes the length limits under
`acceptance_limits`: `statement_cwt_sub_max_utf8_bytes` (1024), `checkpoint_log_id_max_utf8_bytes`
(1024) and `checkpoint_constant_sub_max_utf8_bytes` (256, for a checkpoint `sub` other than `iss`,
`iss#<log_size>` and `iss/logs/<N>`).

**Signed Statements on `/transparency/register-statement`: embedded payloads.** A statement
up to 64 KB is registered; its signature is not verified (the two kinds checked under
`CAPSULE_ANCHOR_REGISTER_CHECKS` are described above). When it names a CWT `sub`, it is
indexed under that subject, and of its payload the service keeps
(`anchoring/payload_policy.py`):

- the payload as submitted, when the statement was made over a hash: the RFC 9943 §6.2
  hash envelope (protected header 258 `payload_hash_alg`, payload of that digest's length),
  or a 32-byte `capsule_id` under the Agent Action Capsule capsule-id content type;
- otherwise only the payload's SHA-256 (the payload is stored detached), unless the
  operator sets `CAPSULE_ANCHOR_STORE_EMBEDDED_PAYLOADS=on`, which keeps payloads up to
  `CAPSULE_ANCHOR_EMBEDDED_PAYLOAD_MAX_BYTES` (default 1024) as submitted.

The receipt covers the statement's `Sig_structure`, payload included, so it verifies the
same either way; re-checking a detached statement's signature needs the payload from its
issuer. `GET /transparency/registration-policy` publishes this policy and what the
service stores and sends, so an issuer can check before submitting (§8.2). Statements
registered before this policy keep what was stored then.

**Checks on `/transparency/register-statement` (`CAPSULE_ANCHOR_REGISTER_CHECKS`).** Two
kinds of statement are checked there: a CLL checkpoint (content type
`application/cll-checkpoint+cbor`, or a claims map whose `kind` is `cll-checkpoint`), held to
what `POST /entries` checks of one, its signature and what the witness holds for its log
included; and a bare Producer Envelope (an
Agent Action Capsule capsule-id content type with no CWT `iss` and `sub`), which is not a
Signed Statement. Any other statement is registered without its signature being verified.

- `count` (the default): registration is unchanged. Each new statement `refuse` would turn
  away is logged as `register checks (count only) would-refuse code=...`, where the code is
  `signature`, `checkpoint`, `log-key`, `continuity` or `producer-envelope`. The count in that line is per instance
  and restarts with it, so add up the log lines.
- `refuse`: such a statement is refused with nothing written: 401 for a checkpoint whose
  signature does not verify, 403 for one signed by another key than its log id is held for,
  409 for one that does not pass the continuity check of a held log (a fork, a rewrite, or, under the
  `enforce` consistency-proof policy, a later one without a consistency proof in an encoding older than
  CLL -04), else 400 (a -04 checkpoint whose log grew from a non-empty state without a proof included). A statement registered before keeps its Receipt.

Run `count` first. A log line does not name the submitter, so set `refuse` once the lines have
stopped, or once their codes and details match nothing you mean to keep accepting.

**A countable Receipt from `POST /entries`.** `CAPSULE_ANCHOR_ENTRIES_CONTINUITY` is `off` by default;
any value but `off` and `on` stops the start. With `on`, a checkpoint that `POST /checkpoints` has not taken
is checked and held as that route does it: the log's key, continuity and the consistency-proof policy refuse
with 403 or 409 and no Receipt whatever `CAPSULE_ANCHOR_ENTRIES_CHECKS` says (the claim checks follow
`CAPSULE_ANCHOR_CHECKPOINT_CHECKS`), and the log's state moves. The entry is
SHA-256 of the statement with its unprotected header emptied, and the Receipt carries `cll-continuity`, so
CLL's `count_receipts` counts it. A checkpoint graded only `registered` (no consistency proof under `warn` or
`off`, claims out of order, or a checkpoint signed again) gets a Receipt without `cll-continuity` and moves no
state. With the setting on, `register-statement` refuses a fork or another key's checkpoint whatever
`CAPSULE_ANCHOR_REGISTER_CHECKS` says. A checkpoint `POST /checkpoints` has already taken gets the plain answer (no
assertion): a log that wants countable Receipts sends each checkpoint here first. A registration made here
with the setting off keeps its Receipt at its id, and posting it again returns it unless the same checkpoint has
since been registered with the setting on, whose Receipt is then the answer. Turning the setting off again
removes no held state. A 409 here names no held size or root.

**Checkpoints that do not fit what the witness holds.** On `POST /entries`, and on
`/transparency/register-statement`, a checkpoint is held to what the witness already holds for its
log: signed by the key an unenrolled log id is held for, and either a checkpoint already held at
its size or one that passes the continuity check of `POST /checkpoints`. Neither route changes
that state (`/entries` does with `CAPSULE_ANCHOR_ENTRIES_CONTINUITY=on`, above). One that does not fit is counted under `count` and refused under `refuse`
(`CAPSULE_ANCHOR_ENTRIES_CHECKS` for `/entries`, `CAPSULE_ANCHOR_REGISTER_CHECKS` for
`register-statement`): 403 `log_key_mismatch` for another key, else 409, naming no size or root.
A log the witness holds nothing for is not refused.
Under `count`, `/entries` logs it as `would-refuse-held`, apart from the claim checks' `would-refuse`.

**Issuers ending `/logs/<N>` (registration policy).** An unenrolled COSE checkpoint whose
`iss` ends `/logs/<N>` is counted under `CAPSULE_ANCHOR_CHECKPOINT_CHECKS=count` and refused
(400) under `refuse` on `POST /checkpoints` and `POST /entries`, and on
`/transparency/register-statement` when `CAPSULE_ANCHOR_REGISTER_CHECKS` is `refuse` too: that
form cannot be told apart from the `sub` that names one of an issuer's logs. `/logs/` elsewhere in an `iss` is not affected.

**Claim-level checks (`CAPSULE_ANCHOR_CHECKPOINT_CHECKS`).** On both checkpoint routes a
COSE checkpoint's claims are also held to these rules: the claims map is deterministically
encoded (integers and lengths shortest, no indefinite length, text claim names, none
repeated, no tag except inside the value of a claim the format does not define),
`issued_at` is an RFC 3339 date-time with upper-case `T` and `Z` and no leap second, and an enrolled log's `kid`
under `alg` -8 is its pinned key.

- `count` (the default): registration is unchanged. Each checkpoint that `refuse` would
  treat differently is logged as `checkpoint checks (count only) would-refuse` or
  `would-lose-continuity`, with its `log_id`, a running count and the reason. To read the
  count before turning refusal on, search the service's logs for
  `checkpoint checks (count only)` and count the lines per `log_id` and per kind. The
  running count in a line covers only the process that wrote it and starts again when it
  restarts, so use the number of lines, not the largest `count=`.
- `refuse`: such a checkpoint is refused (400; 401 for the `kid`). One whose only fault is
  the key order of the claims map is registered, carries no `cll-continuity` and does not
  move the log's state.

In both settings, an answer to `POST /checkpoints` whose Receipt has no `cll-continuity`
says why in `continuity_reason`; `POST /entries` says it in `CLL-Continuity-Reason`.

A Receipt issued under this policy is a COSE Receipt: an inclusion proof in this witness's
own log. It proves that the checkpoint was registered there under the policy above. It
does not prove that anyone else holds the same checkpoint, or that the witness agrees with
anything the checkpointed log contains.

---

## 2. Stand one up

### Service endpoints

The canonical witness surface exposes two routes at the top level (no prefix):

| Method | Path | What it does |
|--------|------|-------------|
| `POST` | `/checkpoints` | Register a CLL checkpoint (`draft-mih-scitt-checkpointed-local-log`). The default path for any `capsule-emit` client. Returns a `CheckpointStampResponse` with `receipt_b64`, `entry_hash`, and `continuity_grade` (`first-seen` / `registered` / `continuity-witnessed`). Verifies the submitter's Ed25519 or ML-DSA signature before signing (see Registration Policy); refuses non-checkpoint bodies with a named 400, and refuses a `consistency_proof`-bearing checkpoint that fails either continuity check with a named 409. Once it holds a checkpoint for an unenrolled log id, refuses that log id's checkpoint signed by any other key with 403 `log_key_mismatch`, naming no size, root or time: an unenrolled log cannot change its key, so a log with a new key starts a new log id or enrolls. |
| `GET`  | `/checkpoints/{log_id}` | Any equivocations detected for `log_id`, to anyone. The last checkpoint witnessed for it (size, root, time, receipt) only to a read signed with the log's own key; a wrongly signed read gets 403. 200 if witnessed at least once, 404 if never; 400 if `log_id` or `sub` contains U+0000 (NUL). See README, "Reading a log's checkpoint back". |
| `POST` | `/register` | Explicit opt-in, plain-SCITT-interop digest registration. Accepts `{"capsule_id": "<64-hex SHA-256>"}`. Returns a full COSE Receipt. A default `capsule-emit` client never calls this. |

Additional routes available for monitors and legacy callers:

| Method | Path | Description |
|--------|------|-------------|
| `GET`  | `/anchor/sth` | Latest signed tree head of the RFC 6962 tree: JSON with an Ed25519 signature ([how to verify](docs/verify-sth.md)) |
| `GET`  | `/anchor/inclusion-proof-ct` | RFC 6962 inclusion proof for a log entry |
| `GET`  | `/anchor/consistency-proof` | RFC 6962 consistency proof between two tree sizes |
| `GET`  | `/anchor/log-pubkey` | The log's Ed25519 public key (`pubkey_hex` + `key_id`) |
| `GET`  | `/anchor/authority-pubkey` | Permanent alias of `/anchor/log-pubkey`, same body, kept for existing callers |
| `GET`  | `/.well-known/did.json` | Authority key as a DID document (JWK OKP, `did:web:<host>`) |
| `GET`  | `/health` (or `/healthz`, `/livez`) | Health check — `ok`, `tree_size`, `storage`, `signing_key_source`, `key_id`, `entry_retention` |
| `POST` | `/v1/digest` | Legacy alias of `/register`, kept for existing callers |
| `POST` | `/transparency/register-statement` | Register a COSE_Sign1 Signed Statement (base64 in JSON envelope) |

The service is a FastAPI application. Interactive API docs are available at `/docs`
on any running instance.

### Log store schema

The production backend is Postgres (`PostgresLogStore`). The schema is created
idempotently at startup — no migration tool is needed for a fresh deployment. The
tables are:

| Table | Purpose |
|-------|---------|
| `log_entries` | Append-only CT log. PK: `log_index BIGINT`. Hash-chained via `prev_log_hash`; per-entry Ed25519 `log_signature` over the tree head. Never pruned by any retention setting — its row count IS `tree_size`. |
| `submitted_statements` | Idempotent dedup + re-issue cache: `entry_hash TEXT PRIMARY KEY` → `receipt BYTEA`, `leaf_index`, `tree_size`, `origin` (how the receipt was first registered, `plain` or `checkpoint`; NULL on a row from before it was recorded, which `GET /entries/{id}` never serves). The ONLY table `CAPSULE_ANCHOR_ENTRY_RETENTION` prunes — see "Retention" below. |
| `checkpoint_statements` | One row per COSE checkpoint statement registered on `POST /checkpoints`: its `statement_id` (SHA-256 of its `protected`, `payload`, `signature`), `sig_digest` (SHA-256 of its Sig_structure), the entry hash and the receipt cache key. It tells a resubmission and a copy signed again from a new checkpoint, and is not pruned with the receipt cache. |
| `checkpoint_records` | One row per `(log_id, mmr_size)` position ever witnessed. First-seen root wins; a conflicting later root triggers an equivocation record instead. Carries the `continuity_grade` this witness assigned when it was accepted. |
| `checkpoint_witnesses` | Chain-tip only: the last-ACCEPTED checkpoint per `log_id`. Backs the legacy `mmr-checkpoint` first-checkpoint-only check, the log-to-key binding of an unenrolled `log_id`, and stage 2's continuity gate (`POST /checkpoints`) -- only advanced on `first-seen` or a verified `continuity-witnessed` acceptance, never on a bare `registered` one. |
| `checkpoint_equivocations` | Fork evidence: appended whenever a different root arrives for an already-witnessed `(log_id, mmr_size)`. Never deleted. |
| `countersigned_roots` | Legacy anchoring path. |
| `log_capsule_bindings` | Sidecar: `log_index → capsule_id` binding for the legacy `GET /v1/inclusion/{capsule_id}` resolve. |
| `subject_index` | Discovery: `(subject, entry_hash)` → `capsule_id_digest`, for `GET /transparency/statements`. |
| `signed_tree_heads` | Single-row singleton: the latest persisted Signed Tree Head (refreshed every 60 s by a background thread even when no new entries arrive). |
| `signed_tree_head_history` | One row per `tree_size` an STH was ever signed at. Indefinitely retained, independent of `CAPSULE_ANCHOR_ENTRY_RETENTION` — see "Retention" below. |

Schema version bumps add columns or tables with `ALTER TABLE … ADD COLUMN IF NOT
EXISTS`. The append-only invariant is that a row, once written, is never MUTATED —
`log_entries`, `signed_tree_head_history`, and `checkpoint_equivocations` are also
never deleted, full stop. `submitted_statements` is the one table this does NOT
apply to: rows there age out under `CAPSULE_ANCHOR_ENTRY_RETENTION` (still never
updated in place — a stale row is deleted outright, not mutated). Prior wording
here said "rows are never deleted or updated" without distinguishing which
invariant covered which table; that read as an unqualified forever-promise this
service was not actually keeping any code to back up. See "Retention" below.

Note: there is also a `SqliteLogStore` (single-file, for local durability testing)
and an `InMemoryLogStore` (volatile, for development only). Use Postgres in
production.

### Configuration

The service is fail-closed on startup. It refuses to start if any required variable
is missing — never silently degraded.

| Variable | Required | Purpose |
|----------|----------|---------|
| `CAPSULE_ANCHOR_SIGNING_KEY` | Yes (or `_FILE`) | Hex-encoded Ed25519 seed (32 bytes = 64 hex chars). Loaded by `load_signing_key()`; never baked into the image. |
| `CAPSULE_ANCHOR_SIGNING_KEY_FILE` | Alt | Path to PEM/PKCS#8 or raw seed file. Used instead of `_SIGNING_KEY` when the file is mounted (e.g. from a secrets manager via a volume). |
| `CAPSULE_ANCHOR_DATABASE_URL` | Yes | Postgres connection URL. Cloud SQL unix-socket form: `postgresql://USER:PASS@/DB?host=/cloudsql/PROJECT:REGION:INSTANCE`. Standard TCP: `postgresql://USER:PASS@HOST:5432/DB`. |
| `CAPSULE_ANCHOR_PUBLIC_HOST` | Yes | The hostname this instance is actually served from. Becomes `did:web:<host>` at `/.well-known/did.json`. No default — must be set, or startup fails. |
| `CAPSULE_ANCHOR_OPERATOR` | No | Optional self-declared operator string, published as the `operator` field in `did.json`. Absent unless you set it. |
| `CAPSULE_ANCHOR_HOST` | No | Bind address (default `0.0.0.0`). |
| `CAPSULE_ANCHOR_PORT` | No | Bind port (default `8000`). |
| `CAPSULE_ANCHOR_STH_REFRESH_INTERVAL` | No | Background STH refresh interval in seconds (default `60`). |
| `CAPSULE_ANCHOR_ENTRY_RETENTION` | No | Entry-retention window: `unlimited` (default) or a positive integer number of seconds. See "Retention" in §4 "Operate". Defaults to today's behavior — unset changes nothing on upgrade. |
| `CAPSULE_ANCHOR_ENTRY_RETENTION_SWEEP_INTERVAL` | No | Seconds between background retention sweeps (default `3600`). Only read — and only starts a thread — when `CAPSULE_ANCHOR_ENTRY_RETENTION` is set. |
| `CAPSULE_ANCHOR_REQUIRE_CONSISTENCY_PROOF` | No | `off`, `warn` or `enforce` (default). What `POST /checkpoints` does with a native CLL log's checkpoint that carries no `consistency_proof` when this witness already accepted a checkpoint for its `log_id`. `off` registers it; `warn` registers it and logs a `consistency_proof_required would-refuse` warning with a per-`log_id` count; `enforce` refuses it (409, `code: consistency_proof_required`). A checkpoint whose log did not grow (`prev_size` equal to `log_size`), or one in the -03 encoding that grows from the empty log, carries no proof and is never refused for its absence. An `mmr-checkpoint` statement on `/transparency/register-statement` for a `log_id` already held is refused under every policy. Foreign accumulators and the JSON wire form are never affected. Any other value fails startup. |
| `CAPSULE_ANCHOR_REGISTER_CHECKS` | No | `count` (default) or `refuse`. What `POST /transparency/register-statement` does with a checkpoint or a bare Producer Envelope that fails its checks |
| `CAPSULE_ANCHOR_ENTRIES_CHECKS` | No | `count` (default) or `refuse`. What `POST /entries` does with a checkpoint that does not fit what the witness holds for its log |
| `CAPSULE_ANCHOR_CHECKPOINT_SUBMITTERS_FILE` | No | Path to a JSON array of enrolled submitter entries. If absent, the in-package default is used; if empty, all `log_id`s use the open self-asserted-key behavior. |
| `CAPSULE_ANCHOR_PUBLIC_LOG` | No | `rekor` or `none` (default `none`). Publishes this witness's own STHs to an external public log — see §6 "Plurality" and `docs/architecture/18-public-log-anchor.md`. Refuses to start with `rekor` if the signing key is ephemeral. |
| `CAPSULE_ANCHOR_REKOR_URL` | No | Rekor instance base URL (default `https://rekor.sigstore.dev`). Only read when `CAPSULE_ANCHOR_PUBLIC_LOG=rekor`. |
| `CAPSULE_ANCHOR_PUBLIC_LOG_INTERVAL` | No | Seconds between scheduled publish attempts (default `300`). |
| `CAPSULE_ANCHOR_PUBLIC_LOG_TIMEOUT` | No | HTTP timeout in seconds for the public-log backend (default `10`). |
| `CAPSULE_ANCHOR_RETIRED_KEYS_FILE` | No | JSON list of `{"kid", "public_key_hex"}` for keys that signed Receipts before a rotation; served by `GET /.well-known/scitt-keys`. An entry may add `"withdrawn": true` (a boolean; default `false`) once the key is no longer trusted: if that key signed an entry's stored Receipt, `GET /entries/{id}` then returns it re-signed by the current key at the same leaf (see `deploy/KEY-MANAGEMENT.md`). A malformed file stops startup. |
| `CAPSULE_ANCHOR_STORE_EMBEDDED_PAYLOADS` | No | `off` (default) or `on`. With `off`, a Signed Statement's embedded payload is stored detached (its SHA-256 only) unless the statement was made over a hash; `on` keeps payloads up to the cap as submitted. Published at `/transparency/registration-policy`. Any other value fails startup. |
| `CAPSULE_ANCHOR_EMBEDDED_PAYLOAD_MAX_BYTES` | No | The cap for `on` (default `1024`; at most the 64 KB statement limit). A larger payload is stored detached. A malformed value fails startup. |
| `CAPSULE_ANCHOR_INSECURE_EPHEMERAL_KEY` | Dev only | Set `1` to allow startup without a configured signing key. An ephemeral key changes on every restart and invalidates all prior receipts. Never set in production. |
| `CAPSULE_ANCHOR_INSECURE_IN_MEMORY` | Dev only | Set `1` to allow startup without `CAPSULE_ANCHOR_DATABASE_URL`. All log state is lost on restart. Never set in production. |

### Identity and key custody

The authority key is the existential asset of the log. It signs every COSE Receipt,
STH and signed root.

**Generate a key (one-time):**

```bash
python3 -c "import os; print(os.urandom(32).hex())"
```

Treat the 64-hex output as a secret — it fully reconstructs the authority identity.
Store it in a secrets manager, not in the image, not in a config file committed to a
repo, and not in a shell history file.

**Key identity.** `key_id` is the first 16 hex characters of `sha256(pubkey_bytes)`
— derived the same way wherever it appears (`/health`, `/anchor/log-pubkey`,
`/.well-known/did.json`, every JSON `Signature` object, and, since
capsule-anchor#104, the protected `kid` (4) of every Ed25519 COSE Receipt; an ML-DSA Receipt
names its own key by its COSE Key Thumbprint). Receipts issued
before #104 carry no `kid`; a verifier resolves their key from one of those surfaces.
Those surfaces give the current Ed25519 key; ML-DSA keys and retired keys are in
`GET /.well-known/scitt-keys`. See **Key rotation** below.

**`did:web` identity.** The DID document at `/.well-known/did.json` is derived from
`CAPSULE_ANCHOR_PUBLIC_HOST` at request time — never hard-coded. When you host an
instance under your own domain, the DID is `did:web:<your-domain>` and the
`verificationMethod` carries your authority public key. This is how a verifier
resolves your key out-of-band without depending on any other operator.

**Software key vs. KMS.** The current implementation (`StaticKeyProvider`) loads the
key from env or file into process memory for signing. A hardware-backed alternative
(`GcpKmsKeyProvider` or equivalent) where the private bytes never enter the process
is the higher-custody path — the `KeyProvider` interface in
`capsule_anchor.contracts.protocols` is the seam for that integration. The KMS path
is not yet implemented in this repo (planned).

---

## 3. Deploy

### Local development (volatile — not for production)

```bash
pip install 'capsule-anchor[postgres]'

# Generate a throwaway key for dev only
export CAPSULE_ANCHOR_SIGNING_KEY=$(python3 -c "import os; print(os.urandom(32).hex())")
export CAPSULE_ANCHOR_PUBLIC_HOST=localhost
export CAPSULE_ANCHOR_INSECURE_IN_MEMORY=1
capsule-anchor
# Listening on http://localhost:8000
```

Or with Docker:

```bash
docker build -t capsule-anchor .
docker run -p 8000:8000 \
  -e CAPSULE_ANCHOR_SIGNING_KEY=<your-hex-seed> \
  -e CAPSULE_ANCHOR_PUBLIC_HOST=your-domain.example.com \
  -e CAPSULE_ANCHOR_INSECURE_IN_MEMORY=1 \
  capsule-anchor
```

### Production (Postgres-backed, Cloud Run)

**Provision the database:**

```bash
# Cloud SQL instance (adjust tier and region for your setup)
gcloud sql instances create YOUR_INSTANCE_NAME \
  --database-version=POSTGRES_15 \
  --tier=db-f1-micro \
  --region=YOUR_REGION \
  --project=YOUR_PROJECT_ID

# Database and user
gcloud sql databases create YOUR_DB_NAME \
  --instance=YOUR_INSTANCE_NAME \
  --project=YOUR_PROJECT_ID

gcloud sql users create YOUR_DB_USER \
  --instance=YOUR_INSTANCE_NAME \
  --password=YOUR_STRONG_PASSWORD \
  --project=YOUR_PROJECT_ID

# Store the connection URL in your secrets manager
# Cloud Run unix-socket form (no TCP, no VPC connector):
echo -n "postgresql://YOUR_DB_USER:YOUR_STRONG_PASSWORD@/YOUR_DB_NAME?host=/cloudsql/YOUR_PROJECT_ID:YOUR_REGION:YOUR_INSTANCE_NAME" | \
  gcloud secrets create YOUR_DB_SECRET_NAME --data-file=- --project=YOUR_PROJECT_ID
```

**Provision the signing key:**

```bash
python3 -c "import os; print(os.urandom(32).hex())" | \
  gcloud secrets create YOUR_SIGNING_KEY_SECRET_NAME --data-file=- --project=YOUR_PROJECT_ID
```

**Deploy-currency rule (important):** before deploying with `--source .`, always
pull to the current remote tip first. A stale local checkout deploys old code —
`--source .` reads whatever is on disk, not what is on the remote. Deploy from a
local checkout that is up to date:

```bash
git fetch origin
git pull --ff-only origin main     # or your base branch
```

**Deploy to Cloud Run:**

```bash
gcloud run deploy YOUR_SERVICE_NAME \
  --source . \
  --project=YOUR_PROJECT_ID \
  --region=YOUR_REGION \
  --port=8000 \
  --allow-unauthenticated \
  --add-cloudsql-instances=YOUR_PROJECT_ID:YOUR_REGION:YOUR_INSTANCE_NAME \
  --set-env-vars=CAPSULE_ANCHOR_PUBLIC_HOST=YOUR_DOMAIN \
  --set-secrets=\
CAPSULE_ANCHOR_SIGNING_KEY=YOUR_SIGNING_KEY_SECRET_NAME:latest,\
CAPSULE_ANCHOR_DATABASE_URL=YOUR_DB_SECRET_NAME:latest
```

**Preserving existing env on updates.** Use `--update-env-vars` and
`--update-secrets` when redeploying to change only the named variables.
`--set-env-vars` drops all previously set variables that are not in the new list,
which can silently unset required config and crash-loop the service. The safe
pattern for a source redeploy that should not touch existing config is:

```bash
gcloud run deploy YOUR_SERVICE_NAME \
  --source . \
  --project=YOUR_PROJECT_ID \
  --region=YOUR_REGION \
  --port=8000
# (no --set-env-vars; --source . picks up the code; existing env and secrets survive)
```

If you need to add or change a variable, name it explicitly with `--update-env-vars`
or `--update-secrets`.

**Map a custom domain:**

```bash
gcloud beta run domain-mappings create \
  --service=YOUR_SERVICE_NAME \
  --domain=YOUR_DOMAIN \
  --region=YOUR_REGION \
  --project=YOUR_PROJECT_ID
```

The command prints the DNS record to add (typically a single
`CNAME <name> ghs.googlehosted.com.`). TLS provisions automatically once DNS
resolves.

**Verify the deployment:**

```bash
curl -s https://YOUR_DOMAIN/health | python3 -m json.tool
# Expect: ok=true, storage=postgres, signing_key_ephemeral=false, tree_size>=0

curl -s https://YOUR_DOMAIN/.well-known/did.json | python3 -m json.tool
# Expect: id = "did:web:YOUR_DOMAIN"
```

---

## 4. Operate

### Health and monitoring

The `/health` endpoint (aliases: `/healthz`, `/livez`) returns a JSON object with:

- `ok` — `true` when the service is up and the store is reachable.
- `storage` — `"postgres"` in production; `"memory"` only for dev.
- `signing_key_ephemeral` — `false` in production. If `true`, the key is throwaway
  and will change on restart. This is a misconfiguration in production.
- `signing_key_source` — `"env"`, `"file:<path>"`, or `"generated"`.
- `key_id` — first 16 hex chars of `sha256(pubkey_bytes)`.
- `tree_size` — current number of entries in the CT log.
- `latest_sth_timestamp` and `latest_root_hash` — present when `tree_size > 0`.
- `entry_retention` — the declared retention posture: `"unlimited"` or `"<seconds>s"`.
  See "Retention" below. Always present — check it before depending on this witness
  for re-issuing a lost receipt.

A witness that stops advancing `latest_sth_timestamp` for longer than your Maximum
Merge Delay (MMD) threshold looks identical to a dead witness to any monitor that
relies on it. The background STH refresh thread (default interval: 60 seconds)
re-signs and persists the STH even when no new entries arrive, so a live-but-idle
witness keeps its timestamp current. Monitor `latest_sth_timestamp` in addition to
`ok`.

**Recommended checks:**

- Uptime check on `GET /health`, expect HTTP 200, interval 1 minute.
- Synthetic write check on `POST /checkpoints` with a garbage body, expect HTTP 400
  (named refusal — the service is up and processing). This does not write to the log
  and is safe to run continuously as a canary.
- Alert on elevated 5xx rate (e.g. Cloud Monitoring `run.googleapis.com/request_count`
  `response_code_class=5xx` > 5 over 5 minutes).
- Alert on elevated latency (e.g. p95 > 3000 ms over 5 minutes).

**Rate limits.** The service enforces a sliding-window rate limit of 300 POST
registrations per minute per process instance (global across `/checkpoints`,
`/register`, `/transparency/register-statement`). In a multi-instance deployment this
limit is per-instance; for a hard cluster-wide cap, add a reverse proxy or WAF in
front. Exceeding the limit returns HTTP 429. Read routes (`GET`) have no rate limit.

Enrolled submitters (see below) are additionally subject to their own per-identity
per-minute cap, configured in `packages/capsule_anchor/config/checkpoint_submitters.json`.

### Backup and restore

**The transparency log is the primary durable state.** If the log store is lost
and not recoverable, all previously issued receipts become unverifiable (the Merkle
tree they reference no longer exists). Backup is not optional.

**Back up the Postgres database.** Enable automated daily backups and
point-in-time recovery (PITR) on your database instance. With Cloud SQL:

```bash
# Confirm automated backups are enabled
gcloud sql instances describe YOUR_INSTANCE_NAME \
  --project=YOUR_PROJECT_ID \
  --format='get(settings.backupConfiguration)'

# List recent backups
gcloud sql backups list \
  --instance=YOUR_INSTANCE_NAME \
  --project=YOUR_PROJECT_ID
```

**Restore procedure (tested against the reference instance):**

Do not restore directly into a production database instance as the first step.
Restore into a fresh scratch instance, verify it, then cut over.

```bash
# Step 1: restore the backup into a new scratch instance
gcloud sql backups restore BACKUP_ID \
  --restore-instance=YOUR_SCRATCH_INSTANCE \
  --backup-instance=YOUR_INSTANCE_NAME \
  --project=YOUR_PROJECT_ID

# Step 2: for sub-daily precision, use PITR instead
gcloud sql instances clone YOUR_INSTANCE_NAME YOUR_SCRATCH_INSTANCE \
  --point-in-time RFC3339_TIMESTAMP \
  --project=YOUR_PROJECT_ID
```

**Cryptographic verification of a restore.** After restoring, verify the data
before cutting over:

1. Recompute the RFC 6962 Merkle root from the restored `log_entries` rows (indices
   `0..N-1`) and confirm it matches the `sth_json` stored in `signed_tree_heads`.
2. Verify the STH Ed25519 signature against your authority public key.
3. Fetch `GET /anchor/consistency-proof?old_size=N&new_size=M` from the production
   instance (where `N` is the restored size and `M` is production's current size) and
   verify the proof offline — this proves the restored snapshot is a valid prefix of
   the live log.

Once verification passes, cut over by updating `CAPSULE_ANCHOR_DATABASE_URL` in
your secrets manager to point at the new instance, then redeploy (source redeploy
picks up the new secret automatically if you use `--set-secrets … :latest`).

### Retention

**Three retentions, not one.** A receipt is self-contained bytes the HOLDER
keeps — verifying it needs the receipt, the entry hash, the audit path, and
this witness's public key, never this witness itself online or holding
anything (see §5 "Verify — offline"). What this witness's OWN retention
actually governs is narrower than "how long is my data safe":

1. **Re-issuing a receipt someone lost** — convenience only. Backed by the
   `submitted_statements` cache, keyed by `entry_hash`.
2. **Consistency from an old entry to the present** — the load-bearing
   property. Backed by `signed_tree_head_history`, retained indefinitely,
   independent of (1).
3. **Equivocation/fork detection over time** — backed by
   `checkpoint_equivocations`, retained indefinitely, independent of (1).

Only (2) and (3) are load-bearing. (1) is the only one `CAPSULE_ANCHOR_ENTRY_RETENTION`
touches.

**The asymmetric trade.** Roots are `O(checkpoints)` — small. Entries are
`O(entries)` — the thing that actually grows without bound, and specifically
`submitted_statements`, which stores every issued receipt as `BYTEA` keyed
by `entry_hash`. Historically this witness never pruned an entry and
persisted only a SINGLE latest Signed Tree Head — the expensive thing was
never pruned and the cheap thing was not retained at all. This inverts that:
`signed_tree_head_history` never deletes a signed root (small); entry
retention — meaning the `submitted_statements` re-issue cache — is now
configurable via `CAPSULE_ANCHOR_ENTRY_RETENTION`.

**What pruning does and does not touch.** Setting `CAPSULE_ANCHOR_ENTRY_RETENTION`
to a number of seconds deletes `submitted_statements` rows older than that
window (a background thread sweeps every `CAPSULE_ANCHOR_ENTRY_RETENTION_SWEEP_INTERVAL`
seconds, default 3600). It NEVER touches `log_entries` (the append-only log
whose row count IS `tree_size` — partial deletion there would corrupt the CT
tree for every future proof, not just old ones), `signed_tree_head_history`,
or `checkpoint_equivocations`. **What you give up:** `GET /v1/inclusion/{capsule_id}`
and any other re-issue lookup for a pruned entry returns 404 instead of the
cached receipt — the ORIGINAL receipt, already handed to the holder at
registration time, is completely unaffected and remains independently
verifiable offline, per §5, for as long as the key that signed it stays
published (see "Key rotation"). A resubmission of the exact same statement after
its cache row was pruned is treated as new (a fresh log entry, a fresh
receipt) rather than an idempotent cache hit — a policy tradeoff, not
corruption; both entries verify.

**Default is unlimited.** Unset — or explicitly `CAPSULE_ANCHOR_ENTRY_RETENTION=unlimited`
— means nothing is ever pruned, byte-identical to every prior release.
Upgrading to this code changes nothing until you opt in.

**Do not copy CCF's retention-relaxation conclusion.** Microsoft's CCF-based
transparency services can relax retention because hardware attestation plus
reproducible, auditable code measurements give a verifier a substitute for
re-deriving the log's own history — the hardware vouches for what the code
did even after the data is gone. This witness has no confidential-computing
attestation. Taking CCF's retention-relaxation conclusion without that
substitute would leave a relying party with NEITHER property: no attestation
AND no re-derivable history. That is why (2) and (3) above are retained
indefinitely and only (1), the convenience cache, is ever configurable.

### Key rotation

Rotation does not invalidate historical receipts, but a receipt only names its
key and never carries it, so publishing retired keys is not optional.

A COSE Receipt's protected header carries `alg` (1), `vds` (395), `kid` (4: the
authority key's `key_id` on an Ed25519 Receipt, the COSE Key Thumbprint on an ML-DSA one) and the CWT claims map (15) holding `iss` (the instance's
`did:web:<CAPSULE_ANCHOR_PUBLIC_HOST>`), `sub` (the registered statement's own
subject, else its `entry_hash`) and `iat`, as RFC 9943 Section 6 requires; plus,
when present, the witness grade (-65537) and `cll-continuity` (-65538, `[status, SHA-256 of the checkpoint's Sig_structure]`; CLL -04 Receipt Requirements). `iat` is always an untagged integer.
Receipts issued before capsule-anchor#104 carry only `iat` in their claims and no
`kid`. A verifier resolves the witness key out of band (`GET /.well-known/did.json`
or `GET /anchor/log-pubkey`), selecting it by the receipt's `kid` or, for a
receipt without one, trying the published keys until one verifies. ML-DSA and retired keys are
served at `GET /.well-known/scitt-keys` and `/.well-known/scitt-keys/{kid}`. Receipts
issued before a rotation stay verifiable only for as long as the retired public
key remains published.

The JSON `Signature` object (STHs, `/anchor/anchor` receipts, transparency-log
entries) carries the same `key_id` as a JSON field.

**Rotation procedure:**

1. Generate a new seed and store it as a new secret version:
   ```bash
   python3 -c "import os; print(os.urandom(32).hex())" | \
     gcloud secrets versions add YOUR_SIGNING_KEY_SECRET_NAME \
     --data-file=- --project=YOUR_PROJECT_ID
   ```

2. Redeploy pointing at the new version:
   ```bash
   gcloud run services update YOUR_SERVICE_NAME \
     --region=YOUR_REGION \
     --update-secrets=CAPSULE_ANCHOR_SIGNING_KEY=YOUR_SIGNING_KEY_SECRET_NAME:latest \
     --project=YOUR_PROJECT_ID
   ```
   STHs and `Signature` objects produced after this redeploy carry the new
   `key_id`, and so do COSE Receipts (`kid`). A receipt issued before
   capsule-anchor#104 names no key; which key signed it is determined only by which
   published key verifies it.

3. Publish the old public key alongside the new one. List the outgoing key in the file named by
   `CAPSULE_ANCHOR_RETIRED_KEYS_FILE` so SCRAPI key discovery
   (`GET /.well-known/scitt-keys`, `/{kid}`) keeps serving it (`deploy/KEY-MANAGEMENT.md`). After rotation,
   `GET /.well-known/did.json` returns only the new key. Verifiers that resolve the
   DID document at verify-time pick up the new key automatically. Verifiers that
   pinned the old key out-of-band must update their pin. Two approaches for
   historical-receipt verifiability:

   - **DID document history (recommended):** include the retired key as an additional
     `verificationMethod` entry in `/.well-known/did.json`. A verifier holding a
     `key_id` (from an STH or other `Signature` object) can then look the old key up
     directly; a verifier holding only a COSE Receipt gets both keys to try, which is
     all it needs and all it can use.
   - **Out-of-band publication:** publish retired public keys (with `key_id`, raw hex,
     and rotation date) in your `CHANGELOG.md` or a `keys/` directory in this repo.

### Before a change to a Receipt's headers

A verifier outside this repository may accept only the header fields it has reviewed, and
refuse a Receipt that carries any other. Who has such an agreed set with this witness:

| Who | Where it is written | What they accept today |
|---|---|---|
| `agentrust-io/trace-registry` | [`LIMITATIONS.md`](https://github.com/agentrust-io/trace-registry/blob/main/LIMITATIONS.md), "The accepted CWT claim set is exactly `iat`"; [`_witness.py`](https://github.com/agentrust-io/trace-registry/blob/main/src/trace_verify/_witness.py) | protected labels 1, 395, 15 and -65537; CWT claim `iat`; `alg` -8 |

**This witness is already outside that set.** A Receipt for the JSON form `trace-registry`
submits now also carries `kid` (label 4) and the CWT claims `iss` (1) and `sub` (2), under
`alg` -19, so their verifier refuses it until the agreed line changes. A COSE checkpoint
also carries -65538 when it is continuity-checked, or when it is a log's first
(`prev_size` 0 with nothing held for the log); that label is not in their set either.

**They are told before the change ships, not after.** A change here means any protected
header label, any CWT claim, `alg`, or the values of the grade. Open an issue or send a note
that names the fields and the date, and agree the date with them. Then update the table and
`test_receipt_header_set_*`, which fail when the set changes.

### Before deploying the log-to-key binding

From capsule-anchor#110 on, an unenrolled `log_id` belongs to the key in its stored
continuity tip (`checkpoint_witnesses.key_id`). Before this change a log could change keys,
and the tip moves only on a first-seen or continuity-witnessed checkpoint, so a tip can hold
an earlier key. For each log whose owner must keep posting and reading, check before the
deploy that the tip names the key that signs the log's checkpoints now (its Ed25519 public
key, 64 lowercase hex):

```sql
SELECT log_id, key_id, mmr_size FROM checkpoint_witnesses WHERE log_id = '<log id>';
```

A log whose tip names another key gets 403 `log_key_mismatch` on its next checkpoint and
`read_key_mismatch` on a signed read after the deploy; it starts a new `log_id`.

### Recovery after a failed checkpoint

If a checkpoint submission is interrupted mid-flight and you are unsure whether it
was recorded, resubmit. The service is idempotent: resubmitting the same checkpoint
(same `log_id`, `mmr_size`, and root) returns the original stamp without creating a
new log entry. A `GET /checkpoints/{log_id}` signed with the log's own key (README,
"Reading a log's checkpoint back") tells you the last proven checkpoint the witness holds
for that `log_id` (those registered without a consistency proof are listed under `unproven`;
the JSON form and foreign accumulators carry none it checks) and its `mmr_size`; an unsigned read shows only its equivocations.

If a checkpoint was accepted but the network dropped the response before the client
received it, the same resubmit behavior applies — the response on resubmit is the
original stamp.

**A witness upgrade does not re-stamp already-witnessed checkpoints.** Idempotency is
keyed on the content-addressed `entry_hash` of the checkpoint itself (`v`, `kind`,
`log_id`, `mmr_size`, `root`, `prev_size`, `prev_root`, `key_id`, `timestamp`), never
on when it was submitted or what code was deployed at the time. If the witness is
redeployed with new receipt fields, a new grade, or any other change to what the
protected header carries, **re-submitting a checkpoint you already submitted before
the redeploy still returns the original stamp — including its original protected
header** — because the bytes are identical and the dedup fires before any new
receipt is built. This has already surprised two of us and an external integrator
who each expected a resubmission to pick up the new format. To see a receipt in the
new format, submit a checkpoint this witness has genuinely never seen before (a new
`mmr_size`/root for that `log_id`) — there is no way to force a re-stamp of an
already-witnessed position short of that.

---

## 5. Verify — offline, without the witness

A receipt is self-contained. Verification does not contact the issuing witness again.

**What the receipt proves:** the entry was in the CT log at the tree size recorded in
the receipt. The inclusion proof is an RFC 9162 Merkle audit path. The receipt is
signed by the witness's authority key.

**Steps:**

1. Obtain the witness's authority public key out-of-band. Resolve
   `GET /.well-known/did.json` at setup time and extract the `x` field from the
   `verificationMethod` (base64url-encoded raw Ed25519 public key), OR fetch
   `GET /anchor/log-pubkey` for the raw hex and `key_id`. Pin this key
   — the point is to verify without trusting the same party again.

2. Recompute the entry hash from the submission you made:
   - For `POST /register` (capsule_id submit): `entry_hash = sha256(bytes.fromhex(capsule_id))`.
   - For `POST /checkpoints` (CLL checkpoint): the registered bytes are the 32-byte
     checkpoint digest, so `entry_hash = sha256(digest)`. The digest is `sha256` of the
     sorted, whitespace-free JSON of the nine-field record `{v, kind, log_id, mmr_size,
     root, prev_size, prev_root, key_id, timestamp}`; the policy's
     `receipts.entry.checkpoint_record` gives how each field is read from a COSE or JSON
     checkpoint. An independent verifier holding the checkpoint can recompute it without
     trusting the response.
   - For `POST /transparency/register-statement` (COSE_Sign1 Signed Statement):
     `entry_hash` is `sha256` of the RFC 9052 `Sig_structure` when the statement is a
     parseable `COSE_Sign1` with an embedded payload (`entry_hash_scheme: "sig_structure"`),
     or `sha256` of the raw bytes otherwise (`entry_hash_scheme: "legacy"`).

3. Compute the CT leaf hash: `sha256(b"\x00" + bytes.fromhex(entry_hash))`.
   This is the RFC 9162 leaf preimage — the `0x00` byte is the leaf-node prefix.

4. Parse `receipt_b64` as a `COSE_Sign1` (CBOR tag 18). Its unprotected header 396,
   key -1, holds an array with one byte string; CBOR-decode that byte string to get the
   inclusion proof `[tree_size, leaf_index, audit_path]`. Recompute
   the root from the leaf hash with RFC 9162 Section 2.1.3.2, which takes the
   left/right order from `leaf_index` and `tree_size` and hashes internal nodes as
   `sha256(b"\x01" + left + right)`.

5. Verify the Ed25519 signature with the pinned public key from step 1 over the
   RFC 9052 `Sig_structure` `["Signature1", protected, h'', root]`: `protected` is
   the receipt's protected header bytes exactly as received, and `root` is the
   32-byte root from step 4. The receipt's payload is detached (nil); the root is
   not carried in it or in any header.

6. The signature covers the root alone, not `tree_size` or `leaf_index`. To bind the
   root to its tree size, verify a signed tree head (`GET /anchor/sth`) and a
   consistency proof from the receipt's tree size to the head's
   (`GET /anchor/consistency-proof`).

`GET /transparency/registration-policy` publishes these rules for the running
instance, with the tree-head signing input and the current `key_id`, in its
`receipts` and `signed_tree_heads` members.

The [`agent-action-capsule`](https://github.com/action-state-group/agent-action-capsule)
library and [`scitt-cose`](https://github.com/action-state-group/scitt-cose) verifier
implement this full offline verification path. Any SCITT-compatible verifier that
understands RFC 9162 COSE Receipts can also verify — the format is standard, not
specific to this implementation.

---

## 6. Plurality — registering with more than one witness

Plurality is not a feature of a single witness. It is a property of the system you
build with multiple witnesses.

**Why it matters.** A receipt from one witness proves inclusion in that witness's log
— it does not prove anything about what other witnesses saw or did not see. A relying
party that holds receipts from two or more independently operated witnesses that
each recorded the same checkpoint at consistent positions has cryptographic evidence
from multiple independent parties. That is the trust story — the math across
independently operated parties, not any single operator's assurance.

**How to register with multiple witnesses.** Point your log client at each witness
URL in turn (or in parallel) after emitting a checkpoint. For `POST /checkpoints`,
each witness issues its own independent receipt signed by its own authority key.
Collect all receipts and store them alongside the checkpoint record.

```bash
# Example: register the same checkpoint with two witnesses
CHECKPOINT_BODY=<your-COSE-checkpoint-bytes>

curl -s -X POST https://WITNESS_A_DOMAIN/checkpoints \
  -H 'Content-Type: application/cll-checkpoint+cbor' \
  --data-binary "$CHECKPOINT_BODY" | python3 -m json.tool

curl -s -X POST https://WITNESS_B_DOMAIN/checkpoints \
  -H 'Content-Type: application/cll-checkpoint+cbor' \
  --data-binary "$CHECKPOINT_BODY" | python3 -m json.tool
```

Each response carries its own `receipt_b64` and `entry_hash`. A relying party can
verify each receipt independently against each witness's own public key (resolved from
each witness's `/.well-known/did.json`).

**What witnesses check.** These checks are the witness's published Registration Policy
(§1, [Registration Policy](#registration-policy)). Each witness independently verifies the checkpoint's
Ed25519 signature before signing, records the entry in its own CT log, and
issues a COSE Receipt. It also remembers, per `log_id`, the last checkpoint it
accepted: for a native CLL log, a later checkpoint that omits the `consistency_proof`
claim is refused under `enforce` and registered only (graded `registered`) under `warn`
(the default) or `off`; a foreign accumulator's checkpoint is never refused for the proof's
absence (see §1, [Registration Policy](#registration-policy)). One that carries a `consistency_proof`
is checked on two axes — the claimed `prev_size`/`prev_root` must equal what this
witness itself last accepted, AND the proof must independently verify (via the
neutral CLL core's `verify_consistency`) as extending that same state — refused with
409 on either failing, graded `continuity-witnessed` on both passing. A `log_id` this
witness has never seen is graded `first-seen`. See the main README's
[`/checkpoints`](README.md#checkpoints--checkpoint-witnessing-default-witness-host)
section for the full three-grade table. **Honesty:** a `continuity-witnessed` grade
describes only what THIS witness independently checked against its own recorded
view — it is operated by the party that publishes the specification, and
independence of that operator is yours to assess. Running more than one witness (see
above) remains the anti-equivocation lever a single witness's own claim cannot
provide.

**Equivocation detection.** If the same `(log_id, mmr_size)` position is submitted
twice with different roots, the witness records both as an equivocation event (in the
`checkpoint_equivocations` table) and surfaces them on
`GET /checkpoints/{log_id}` under the `equivocations` field, to any reader, signed or
not. From capsule-anchor#110 on, only the log's own key can submit at its positions (an
unenrolled log id is bound to its first key), so a new equivocation is a fork by the log
itself; one recorded earlier may have been planted under its id by another key. This is the
detect-and-surface mechanism; refusing the write on equivocation is planned for a
later stage.

**Operating your own witness.** Any party can run this software under their own
domain, sign with their own key, and contribute an independent receipt. Nothing in
the protocol requires a specific operator. `CAPSULE_ANCHOR_PUBLIC_HOST` derives the
DID from whatever hostname you actually serve from, so the witness's identity is
yours, not ours.

**Rekor as the first external log.** Running more than one *witness* (above) is one
axis of plurality; a witness can also publish its OWN Signed Tree Heads into a
third-party-operated transparency log it does not control — set
`CAPSULE_ANCHOR_PUBLIC_LOG=rekor` (off by default) to publish to Sigstore's public
Rekor instance on a schedule. This is orthogonal to multi-witness plurality: it does
not replace running a second witness, it gives ANY single witness (including one you
run yourself) an externally-checkable claim that its own tree head history has never
been rewritten. See `docs/architecture/18-public-log-anchor.md` for the full design
and `GET /anchor/public-log/latest` for the current publication state.

**Adding a second external log.** The `PublicLog` protocol
(`capsule_anchor.contracts.protocols`) is the seam: a peer witness reachable via
`POST /checkpoints` (the code already supports this — see "How to register with
multiple witnesses" above) or a second transparency-log backend both satisfy it.
Rekor plus one independently-operated peer witness is a strong plural story without
requiring a second Rekor-shaped log to exist.

---

## Appendix: enrolled submitters

`POST /checkpoints` is open by default — any COSE_Sign1 checkpoint verifying under
its own self-asserted `kid` is accepted for any `log_id`. A named external log can
additionally be *enrolled*: a config-driven allowlist
(`packages/capsule_anchor/config/checkpoint_submitters.json`) pins a specific
`log_id` (the CWT `iss`) to a specific public key (`pubkey_hex`; Ed25519 unless the
entry says `"alg": "ML-DSA-65"` or `"ML-DSA-87"`). For an enrolled `log_id`,
the witness uses only the pinned key (under `-8` the envelope's own `kid` is ignored;
under `-19`, `-49` and `-50` it must name the pinned key), so a
stranger cannot mint a stamp for an enrolled identity by self-signing with an
arbitrary key.

An enrolled entry's stamp additionally carries a `grade`:

| `grade` | Meaning |
|---------|---------|
| `mmr-verified` | The submitter's commitment is the CLL MMR peaks-and-root scheme, which this witness fully understands. |
| `observed-only` | A foreign accumulator this witness does not independently verify — it checks the signature under the pinned key, then registers and timestamps the submitted commitment bytes. Never equivalent to `mmr-verified`. Receipts issued before this label replaced `countersigned-observed` keep that older label, which means the same thing. |

Enrollment is a committed config change and redeploy, not an open signup mechanism.
Every `log_id` that is not enrolled keeps the default open self-asserted-key behavior
and receives no grade.

**One entry in the shipped config, `asg-selftest/v1`, is self-operated — read it as
zero evidence, not a second witness.** It exists solely so the `grade: mmr-verified`
code path can be exercised end to end at all (there is otherwise no live way to
observe it: the one native-MMR checkpoint this witness has ever seen was witnessed
before that grade existed, and re-submitting it returns the original pre-upgrade
stamp — see "A witness upgrade does not re-stamp already-witnessed checkpoints"
above). A grade this witness assigns to a log it also operates corroborates nothing
about independence — the same "producer-operated witness is not independent" limit
that applies to every self-hosted witness applies here with no exception. If you see
a receipt for `asg-selftest/v1`, it proves the code emits a signed grade; it is never
citable as a second party's attestation.

---

## References

- [RFC 9943](https://www.rfc-editor.org/rfc/rfc9943) — SCITT Architecture (Transparency Service)
- [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162) — Certificate Transparency v2
- [RFC 6962](https://www.rfc-editor.org/rfc/rfc6962) — Certificate Transparency v1
- [draft-ietf-cose-merkle-tree-proofs](https://datatracker.ietf.org/doc/draft-ietf-cose-merkle-tree-proofs/) — COSE Receipt format
- [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032) — Ed25519
- [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052) — COSE_Sign1
- [draft-mih-scitt-checkpointed-local-log](https://datatracker.ietf.org/doc/draft-mih-scitt-checkpointed-local-log/) — CLL checkpoint wire format
- [`agent-action-capsule`](https://github.com/action-state-group/agent-action-capsule) — reference library and offline verifier
- [`scitt-cose`](https://github.com/action-state-group/scitt-cose) — vendor-neutral RFC 9162 receipt verifier
- [`deploy/DEPLOY.md`](deploy/DEPLOY.md) — Cloud Run deployment walkthrough
- [`deploy/KEY-MANAGEMENT.md`](deploy/KEY-MANAGEMENT.md) — full key rotation and custody story
