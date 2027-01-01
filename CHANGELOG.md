# Changelog

All notable changes to `capsule-anchor` are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); this project uses
[Semantic Versioning](https://semver.org/) once it reaches 1.0.

## [Unreleased]

### Defaults change in the release after the one that brings these checks

`CAPSULE_ANCHOR_REGISTER_CHECKS`, `CAPSULE_ANCHOR_ENTRIES_CHECKS` and `CAPSULE_ANCHOR_CHECKPOINT_CHECKS` default
to `count` in the release that brings them and to `refuse` in the release after it. If you run your own witness,
read the `would-refuse` lines under `count` before you upgrade past that.

### Changed answers on the hosted witness

witness.agentactioncapsule.org answers differently since 2026-12-31 23:29Z (17:29 US Central). It runs `CAPSULE_ANCHOR_ENTRIES_CHECKS`, `CAPSULE_ANCHOR_REGISTER_CHECKS` and `CAPSULE_ANCHOR_CHECKPOINT_CHECKS` all on `refuse`, with the consistency-proof policy `enforce`. Receipt headers and keys are unchanged, and registrations made earlier keep their Receipts.

- `POST /entries`, `POST /transparency/register-statement`: a CLL checkpoint of an unenrolled log signed by another key than its log id is held for is refused (403). An enrolled log is verified under its pinned key, so another key's signature does not verify (401). A bad signature now answers 401 on register-statement.
- The same two routes answer 409 to a checkpoint that does not pass the continuity check against the state the witness holds for its log: a fork or rewrite, and also, for a checkpoint in an encoding older than CLL -04, an honest later one the witness does not hold yet that carries no consistency proof from that state. In the -04 encoding and later, a checkpoint whose log grew from a non-empty state without a proof is malformed: 400 on these two routes and on `POST /checkpoints`. Send the checkpoint with a consistency proof from the witness's state. That state is the one left by the last checkpoint that moved it: one answered `first-seen` or `continuity-witnessed` the first time it was sent (one answered `registered` does not move it, and resending an older checkpoint returns its old answer without moving it), and a continuity 409 of `POST /checkpoints` names its size and root; the 409 of the other two routes does not.
- `POST /transparency/register-statement`: a bare Producer Envelope is refused (400). Send a Signed Statement with CWT `iss` and `sub`.
- `POST /checkpoints`, and the same checkpoints on `/entries` and register-statement: claims that are not deterministically encoded, an `issued_at` that is not an RFC 3339 date-time with upper-case `T` and `Z` and no leap second, or an unenrolled `iss` ending `/logs/<N>` are refused (400); an enrolled log's `-8` checkpoint with another `kid` than the pinned key is refused (401). Claims that are only out of order are accepted without a continuity assertion.

`GET /transparency/registration-policy` states the policy in force.

### Fixed

- A rate-limit 429 carries `Retry-After` (capsule-anchor#109).
- The registration policy no longer says a bare Producer Envelope is verified under
  `CAPSULE_ANCHOR_REGISTER_CHECKS=refuse`: it is refused without that check.

### Added

- `CAPSULE_ANCHOR_ENTRIES_CONTINUITY` (`off` by default): with `on`, `POST /entries` checks a checkpoint's
  continuity as `POST /checkpoints` does, refuses a fork with no Receipt (`register-statement` refuses one too
  while it is on), logs the statement with its
  unprotected header emptied and returns a Receipt carrying `cll-continuity`, which CLL's `count_receipts`
  counts (#211).
  With it on, a checkpoint the witness already holds from other statement bytes is answered 409 saying so,
  not that it does not extend what the witness holds.
- An unenrolled checkpoint whose `iss` ends `/logs/<N>` is counted, or refused under
  `CAPSULE_ANCHOR_CHECKPOINT_CHECKS=refuse`, as a registration policy of this service.
- `POST /entries` holds a checkpoint to what the witness holds for its log (the key, and the continuity check
  of `POST /checkpoints`), under `CAPSULE_ANCHOR_ENTRIES_CHECKS`: `count` logs one that does not fit, `refuse`
  answers 403 or 409. A checkpoint that does not parse or whose signature does not verify is answered 400 or 401
  (#211).
- `CAPSULE_ANCHOR_REGISTER_CHECKS`: `/transparency/register-statement` checks a statement that is a CLL
  checkpoint or a bare Producer Envelope. `count` (the default) registers it as before and logs what
  `refuse` would turn away.
- **A burst test**: `deploy/burst_test.py` submits checkpoints of several logs at once and reports status codes and
  latencies. It refuses a host that is not local unless `--allow-public-host` is given. By Steven (#31).
- **A revision check**: `deploy/check_revision.sh` compares the `git-sha` label of each revision that takes traffic
  with `origin/main` or a release tag; `deploy/cloudbuild.yaml` sets the label from `_GIT_SHA`. By Steven (#31).
- A leak lint in CI: internal task ids and the terms of a list held in a repository secret fail
  the check (#83).

### Changed

- `GET /anchor/sth` also returns `signed_timestamp`, the timestamp string the signature covers
  (ending in `+00:00`); `timestamp` is unchanged (#144).
- Docs say what the signed tree head is and link `docs/verify-sth.md` (#156), call the legacy
  `/anchor/anchor` result a signed root (#161), cite RFC 9942 for the Receipt format (#215), use
  `seal()` in ADOPT.md, and drop internal references from the hostname lint's text. The cross-witness build
  notes and the tree-size watcher example are removed.
- `checkpointed-local-log` is bounded to `>=0.24.0,<0.25` (it had no upper bound), so a later minor release
  reaches the witness only when this bound is raised. A regression test covers a bignum inside a claim
  the reader does not name.

### Added

- **A restore drill for the log store**: `deploy/BACKUP-RESTORE.md` and `deploy/verify_restore.py`, which checks a
  restored `log_entries` table (no gap, unbroken hash chain, well-formed digests and signatures); with
  `--public-key` it verifies the signatures, and with the live `tree_size` and root it checks that the first
  `tree_size` entries are the ones that root commits to. By Steven (#31), with the root check added.
- **`GET /anchor/log-pubkey` serves the log's public key.** It returns the same body as
  `GET /anchor/authority-pubkey` (`pubkey_hex`, `key_id`), and the docs, the registration
  policy's `receipts.key.public_key` and the `local-witness` workflow now name it.
  `/anchor/authority-pubkey` stays served as a permanent alias with the same body, so existing
  callers keep working; both routes share one handler body and a test checks they answer
  byte-for-byte the same. The cross-witness smoke example asks for `/anchor/log-pubkey` and
  falls back to the alias on a 404 from a witness deployed before it.
- **Claim-level checks on a COSE checkpoint, with a count-only first step.** `CAPSULE_ANCHOR_CHECKPOINT_CHECKS` is
  `count` (the default: registration is unchanged, and each `log_id`'s would-be outcomes are logged and counted)
  or `refuse`. Under `refuse`, both checkpoint routes refuse a claims map that is not deterministically encoded
  (a CBOR integer or length that is not shortest, an indefinite length, a tag outside the value of a claim the
  format does not define, a repeated or non-text claim name), an `issued_at` that is not an RFC 3339 date-time, and, for an enrolled log under `alg` -8, a `kid` that is
  not its pinned key; a map whose only fault is key order is registered without `cll-continuity` and moves no state.
- The answer to `POST /checkpoints` carries `continuity_reason` when the Receipt has no `cll-continuity`;
  `POST /entries` says so in a `CLL-Continuity-Reason` header.
- A `POST /entries` 409 that refuses a checkpoint for continuity carries `CLL-Continuity-Reason` too
  (other 409s do not), with one of two fixed
  values: `the checkpoint does not extend what this witness holds`, or
  `this witness holds this checkpoint from another statement of it`.

## [0.4.0] — 2026-12-23

### Upgrading from 0.3.0

- **A checkpoint without a consistency proof is now refused by default.** This is a native CLL
  checkpoint in the COSE form whose log grew since the one this witness holds: it gets 409,
  `code: consistency_proof_required`. To keep accepting it, set
  `CAPSULE_ANCHOR_REQUIRE_CONSISTENCY_PROOF=warn`; it is then registered, but never becomes the log's
  state. The JSON form, foreign accumulators and a checkpoint whose log did not grow are not affected,
  and a draft-04 checkpoint whose log grew needed its proof already, under every setting.
- Set the ML-DSA-87 key before deploying this together with the CNSA 2.0 checkpoint profile (#164): a CNSA 2.0
  checkpoint is otherwise refused with 501. Steps: `deploy/DEPLOY.md`.
- A client reading `GET /checkpoints/{log_id}` may now get a body with no top-level `mmr_size`, with
  checkpoints listed under `unproven`.
  A log that read at its largest checkpoint now reads at its last proven one.

### Changed

- **The consistency-proof policy now defaults to `enforce`.** It applies to the checkpoints named
  under Upgrading above. A deployment that already sets
  `CAPSULE_ANCHOR_REQUIRE_CONSISTENCY_PROOF` keeps its setting; the change to what
  `GET /checkpoints/{log_id}` returns (Fixed) applies to it too.

### Added

- **The witness signs Receipts with ML-DSA, so a record can be re-anchored post-quantum (#201).** Ed25519 (-19)
  stays the default. A registration that sends `Receipt-Alg: ML-DSA-65` gets an ML-DSA-65 (-49) Receipt, and
  opting in on a statement already registered returns a new ML-DSA Receipt over the same leaf while the
  Ed25519 one stays readable and verifies. The Receipt of a CNSA 2.0 checkpoint is always ML-DSA-87 (-50) with a
  SHA-384 thumbprint `kid`. Either is refused (501), never downgraded to Ed25519, when its key
  (`CAPSULE_ANCHOR_RECEIPT_MLDSA65_KEY`, `CAPSULE_ANCHOR_RECEIPT_MLDSA87_KEY`) is not configured. The keys are
  served as AKP COSE Keys at `/.well-known/scitt-keys` and listed in the registration policy.
- **The witness keeps and serves the ML-DSA public key a checkpoint was verified under (#197).** An ML-DSA `kid`
  is only a thumbprint, so an Auditor needs the key to redo the signature check. `GET /checkpoint-keys/{kid}`
  returns it as an AKP COSE Key, and the signed `GET /checkpoints/{log_id}` carries it as `key_b64url`, looked up
  by the record's own key. It is the key this witness verified under, not a claim that it is the log's producer.
  A checkpoint registered before this change has none until a new registration verifies under the same key.
- **`POST /entries` gives a History anchor its Receipt (#207).** A SCRAPI client posts a COSE_Sign1 CLL checkpoint
  statement exactly as signed and gets a 201 Receipt whose leaf is SHA-256 of those bytes, the checkpoint's
  anchor, so `capsulectl verify --history` can report `anchor_witnessed` PASS from this witness. The route is
  checkpoint-only and verifies the signature as `POST /checkpoints` does; it moves no checkpoint state, and a
  statement it registered is never answered back by `POST /transparency/register-statement`.
- **Publishing `capsule-anchor` to PyPI is set up (#213).** `.github/workflows/publish-python.yml` publishes a `v*` tag
  by trusted publishing after building the wheel, installing it in a clean venv and requiring `/health`
  to answer; RELEASING.md describes it. The first release published this way is 0.3.0.

### Fixed

- **A Cloud Build deploy keeps the ML-DSA Receipt keys (#203).** `deploy/cloudbuild.yaml` now lists
  `CAPSULE_ANCHOR_RECEIPT_MLDSA65_KEY` and `CAPSULE_ANCHOR_RECEIPT_MLDSA87_KEY` (secrets from the new
  `_MLDSA65_KEY_SECRET` and `_MLDSA87_KEY_SECRET` substitutions) next to the signing key and database URL, and
  uses `--update-secrets` so other mounts, such as the retired-keys file, stay. Before, its `--set-secrets`
  replaced the list and dropped them. `deploy/DEPLOY.md` no longer has the operator pass the full list by hand.
- **`deploy/cloudbuild.yaml` can update the hosted witness (#205).** It targets `capsule-witness` by default and
  uses `--update-env-vars`, so a deploy keeps `CAPSULE_ANCHOR_PUBLIC_HOST`, the consistency-proof setting and the
  public log it had, instead of replacing them. The documented `--substitutions` example is now one shell argument.
- **`Location` of `POST /entries` and `GET /entries/{id}` names the scheme the caller used (#209).** Behind a
  TLS-terminating proxy it said `http://`; it now follows `X-Forwarded-Proto` (`http` or `https` only).
- **The local witness starts with a certificate Go accepts on macOS.** With `/usr/bin/openssl`
  (LibreSSL), `ci/local-witness/start.sh` wrote explicit curve parameters, which Go clients refuse.
- **A checkpoint without a consistency proof never becomes a log's state.** Under `warn` and `off`,
  `GET /checkpoints/{log_id}` returned the log's largest checkpoint, proven or not, so the holder of
  the log's key could move the read to a second history. It now returns the last proven one, and a signed
  read lists the others under `unproven`; a log that holds only unproven records returns no checkpoint
  state. This applies to checkpoints already stored. A proven checkpoint
  also takes a position an unproven one held. Foreign accumulators and the JSON form read as before.
  Where a store already kept only an unproven record at a size later reached with a proof, the read
  holds at the previous proven one until the log's next checkpoint.
  Only the holder of the log's own key can do this.

## [0.3.0] — 2026-12-17

### Upgrading from 0.2.0

This release is breaking for verifiers that know only COSE alg -8 (0.x carries a breaking change
in the minor version).

- Upgrade `capsulectl` first (capsule-evidence `capsulectl/v0.1.18`, or `capsulectl/v0.1.16` from
  evidencebook), then deploy this release. New Receipts carry alg -19; a verifier without -19
  refuses them (Changed).
- Receipts issued before this release carry -8 and keep verifying.

### Changed

- **Receipts are signed with COSE alg -19 (Ed25519, RFC 9864) instead of -8 (#92).** Upgrade
  `capsulectl` first: a verifier that does not accept -19 refuses the new Receipts. The verifiers
  that read them accept -19 from agent-action-capsule go v0.31.0, checkpointed-local-log go v0.9.0
  and `capsulectl` v0.1.18 (capsule-evidence; evidencebook `capsulectl/v0.1.16` is built on the same core). Receipts issued before this release
  carry -8 and keep verifying. The COSE Keys at `/.well-known/scitt-keys` no longer name an `alg`,
  so one key verifies both generations.

### Added

- **The witness accepts the CNSA 2.0 checkpoint profile of CLL -05 (#164).** An ML-DSA-87
  checkpoint with a 48-byte SHA-384 thumbprint `kid` is witnessed over an MMR_SHA384 log: 48-byte
  peaks, SHA-384 fold and consistency proof, `root` and `prev_root` of 96 hex characters. A
  checkpoint that mixes the two hashes, or a `log_id` that changes its hash, is refused; a
  producer that moves to the profile starts a new log. Tested against the CLL vectors at
  checkpointed-local-log d8ecc1cb3 (`cll-03-signature-vectors`, `mmr-sha384-vectors`). A signed
  read of such a log uses the SHA-384 thumbprint of the key. The receipt signing algorithm is
  unchanged.

## [0.2.0] — 2026-12-15

### Upgrading from 0.1.8

This release is breaking (0.x carries a breaking change in the minor version). Check these before
upgrading; the details are in the entries below.

- The countersign module and `POST /countersign/register` are gone (Removed). A deployment that
  runs countersign installs the package that now carries it next to this one.
- A receipt stored before this release has no recorded origin and is no longer served by
  `GET /entries/{id}` (Changed).

### Added

- **SCRAPI resources (#188).** `GET /entries/{id}` (receipt resolution, draft-ietf-scitt-scrapi-11
  section 2.4), `GET /.well-known/scitt-keys` and `GET /.well-known/scitt-keys/{kid}` (key discovery,
  sections 2.1 and 2.2). `/entries/{id}` answers the COSE Receipt of a plain registration and never a
  checkpoint receipt or a signed statement. Errors on these routes are concise problem details (RFC 9290).
  `CAPSULE_ANCHOR_RETIRED_KEYS_FILE` lists retired keys so earlier receipts still resolve their key.
- **A startup extension hook (provisional, v0).** An installed package mounts routes through the
  `capsule_anchor.extensions` entry-point group (`docs/extensions.md`). No extension is bundled; any installed package that registers the entry point is loaded at startup.
- `RELEASING.md`, `MAINTAINERS.md` and `docs/dependencies.md` (runtime dependencies and licences).
- **A Receipt signed by a withdrawn retired key is re-issued (#191).** An entry of `CAPSULE_ANCHOR_RETIRED_KEYS_FILE` may carry
  `"withdrawn": true`; `GET /entries/{id}` then returns that plain registration's Receipt re-signed by the current key at the
  same leaf (no new leaf), keeping the original `iat` and taking the current `kid` and `iss`
  (draft-ietf-scitt-scrapi-11 section 2.1; the `iat` rule is this service's own). The file format is backward compatible.

### Changed

- **A statement's receipt records how it was first registered** (`submitted_statements.origin`, added
  on start-up). A receipt stored before this carries no origin and is not served by `GET /entries/{id}`.
- **A short outage no longer pages anyone (#189).** The witness monitor
  (`ci/witness-monitor/probe.py`) retests a sample that got no 200 every 30 s for 5
  minutes before it reports; slow answers and the tree_size tripwire are not retested.
  The uptime alert policies for the witness and anchor in `fluxxom` fire after 5
  minutes of failure instead of 60 s (`deploy/DEPLOY.md`, Uptime monitoring).

### Removed

- **Breaking: the countersign module** (`capsule_anchor.countersign`, `POST /countersign/register`,
  `COUNTERSIGN.md`, the `CAPSULE_ANCHOR_COUNTERSIGN*` and `CAPSULE_ANCHOR_REGISTRATION_POLICY`
  settings) and the `agent-action-capsule` direct dependency. It moves out of this repository, behind the
  extension hook. A deployment that runs countersign installs that package next to this one.

## [0.1.8] — 2026-12-10

### Upgrading from 0.1.7

Check these before upgrading; the details are in the entries below.

- A stored `log_id` containing U+001F must be dealt with first (Added, CLL -04 empty log).
- An unsigned `GET /checkpoints/{log_id}` returns only `log_id` and `equivocations`; watchers
  must sign their reads (Security).
- A log id is bound to its key (Security).
- New receipts say `observed-only`, not `countersigned-observed` (Changed).
- A proof-less checkpoint of a known log in the CLL -04 form is refused under `warn` (Added).
- `GET /anchor/transparency-log` returns at most 1000 entries per response (Changed).
- Resubmitting a checkpoint whose Receipt was pruned answers 409 (Changed).

### Added

- **`POST /checkpoints` accepts an empty-log checkpoint and any constant CWT `sub`**
  (capsule-anchor#173), as checkpointed-local-log -03 allows. An empty log is `log_size` 0 with
  zero-length commitments and no proof. A `sub` other than `iss`, `iss#<log_size>` and
  `iss/logs/<N>` names a log held under `iss`, U+001F, `sub`, read back with
  `GET /checkpoints/{iss}?sub={sub}` behind the same signed read; those three forms keep their
  keys. Such a `sub` is a text string of at most 256 bytes without control characters. **Now
  refused:** a COSE `iss` containing U+001F (400), and an `mmr-checkpoint` statement whose
  `log_id` contains it. README.md lists every refusal kept. **Before upgrading**, check that no
  stored `log_id` contains U+001F, in each of `checkpoint_witnesses`, `checkpoint_records`
  and `checkpoint_equivocations`, and `checkpoint_statements` if the table already exists
  (this release creates it) (`SELECT log_id FROM <table> WHERE
  log_id LIKE '%' || chr(31) || '%'`; SQLite: `char(31)`). A row there was written under a literal
  issuer by an earlier version and would be read as part of an `(iss, sub)` log: if the query
  finds any, hold the upgrade and keep the data until you have decided how to move it.
- **`POST /checkpoints` accepts the CLL -04 checkpoint wire form** (capsule-anchor#170). The
  protected `content_type` may be absent; the CWT `sub` may be `iss/logs/<N>`, which names a log of
  its own (state, deduplication and `GET /checkpoints/{log_id}` are per `(iss, sub)`; enrollment and
  the rate limit stay per `iss`); `commitment` and `prev_commitment` may be the concatenated peaks;
  `consistency_proof` may be the bstr `[prev_size, log_size, paths, right-peaks]`. A checkpoint in
  that encoding must carry a proof when its log grew from a non-empty state, the proof is verified
  from the checkpoint alone (also for a log the service has not seen), and it must extend the state
  exactly: a proof-less checkpoint of a known log is no longer registered under the `warn` policy.
  The JSON form and the COSE form accepted before are unchanged. The shared vectors of
  checkpointed-local-log (`receipt-continuity-vectors`, `service` cases) run unchanged through the
  endpoint in `packages/tests/test_checkpoint_draft04_wire.py`.
- **`POST /checkpoints` accepts ML-DSA-65 and ML-DSA-87 checkpoints** (COSE `-49`, `-50`),
  and Ed25519 under `-19`. An unenrolled ML-DSA log sends its public key in the
  `Checkpoint-Key` header; its SHA-256 thumbprint must be the `kid`. Enrolled entries may
  pin an ML-DSA key with `alg`. Signed reads accept the log's ML-DSA signature. Requires
  `scitt-cose` 0.6.0 or later (capsule-anchor#163).
- **The registration policy says whether a consistency proof is required.**
  `GET /transparency/registration-policy` gains `consistency_proof`: this instance's
  `policy` (`off`, `warn` or `enforce`), what it applies to, what it exempts and the
  refusal `enforce` answers with. The hosted witness is configured with `enforce`; the
  default stays `warn` (capsule-anchor#85).
- **The registration policy says how to check a receipt.** `GET /transparency/registration-policy`
  gains `receipts` (the entry rule for each `entry_hash_scheme`, the RFC 9162 leaf, the receipt's
  protected header, where the unsigned inclusion proof sits, what the signature covers, and the
  receipt key with its selection and rotation) and `signed_tree_heads` (the tree-head signing input,
  whose timestamp ends in `+00:00` where `/anchor/sth` shows `Z`, tracked in #144, and how to bind a receipt's root
  to a verified head). An outside verifier of a receipt signed by a published key needs no other document from this service. OPERATOR_GUIDE's receipt steps no
  longer say the root sits in the protected header (#124).
- **`ci/local-witness`, a witness for other repositories' CI.** A composite action starts
  this service inside the calling job over TLS on `localhost` (its own venv, an in-memory
  store, a throwaway key), outputs the URL, the authority public key, a CA bundle for
  `SSL_CERT_FILE` and the log path, and blocks the hosted witness's hostnames for the rest
  of the job. `ci/local-witness/check` prints the log and fails unless it answered a
  `POST /checkpoints`. CI jobs that test witnessing use it instead of posting to
  `witness.agentactioncapsule.org` (#109).
- **A monitor for the hosted witness.** `.github/workflows/witness-monitor.yml` sends three
  `GET /health` to `witness.agentactioncapsule.org` every 15 minutes and fails when one gets
  no 200 or two take longer than 5 s; a failed scheduled run opens or comments on one
  `ci-red` issue, so a person hears of it the same day. It only reads (#109).

### Changed

- **The package says its own version.** `pyproject.toml` said `0.1.0` at every tag from
  v0.1.0 to v0.1.7, and so did `/openapi.json`. It now says `0.1.8`, and `/openapi.json`
  reports the installed package's version instead of a second copy of the number. This file
  gains the 0.1.2 to 0.1.7 sections, split from what had collected under Unreleased by the tag
  each entry shipped in, each dated by its tag (UTC).
- **A NUL in an identifier is refused with a 400** (capsule-anchor#180): U+0000 in a COSE
  checkpoint's CWT `iss` or `sub`, in an `mmr-checkpoint` statement's `log_id`, or in a
  statement's CWT `sub` on `POST /transparency/register-statement` (`/register` and `/v1/digest`
  answer the same for a digest that reads as such a statement). On Postgres these answered
  500. (A checkpoint with a constant `sub` already refused it, as a control character.) A statement already registered on `/transparency/register-statement` still returns its
  receipt.
- **A NUL in the other stored or queried inputs is refused with a 400** (capsule-anchor#183):
  `key_id` or `timestamp` in an `mmr-checkpoint` statement; the `issued_at` claim of a COSE
  checkpoint; `log_id`, `key_id` or `timestamp` of a JSON checkpoint; `subject` on
  `GET /transparency/statements`; and `log_id` or `?sub=` on `GET /checkpoints/{log_id}`. On
  Postgres these answered 500. A statement already registered on
  `/transparency/register-statement` still returns its receipt.
- **A lone surrogate in a checkpoint identifier is refused with a 400** (capsule-anchor#183):
  in `log_id`, `key_id` or `timestamp` of a JSON checkpoint, where Postgres answered 500, and
  of an `mmr-checkpoint` payload.
- **Over-long identifiers are refused with a 400** (capsule-anchor#176, #179). A checkpoint
  `log_id` over 1024 bytes of UTF-8, on `POST /checkpoints` in any `sub` form or in an
  `mmr-checkpoint` statement, and a statement's CWT `sub` over 1024 bytes on
  `POST /transparency/register-statement`. On Postgres a key too long to index used to answer 429
  "the log is busy". A statement registered before the limits still returns its receipt; a log
  held under a longer `log_id` takes no new checkpoint. The limits are in
  `GET /transparency/registration-policy` (`acceptance_limits`).
- **A native checkpoint's `commitment` and `prev_commitment` must have the peak count of their size**
  (capsule-anchor#171; CLL -04 checks 3 and 4). A checkpoint whose log did not grow was already
  held to it. A size that is not a complete MMR size, a commitment with another number of peaks
  (for example one peak holding the fold of the peaks of a size that has two) and a `prev_commitment`
  that is empty for a non-empty `prev_size` are refused with 400, on every checkpoint of a native
  log. Enrolled foreign accumulators and the JSON form are not checked, as before. A tip stored
  before this change is compared by its folded root only, and keeps whatever commitment it was
  accepted with.
- **Checkpoint Receipts carry `cll-continuity` and `iat` as checkpointed-local-log draft -04
  requires.** For a COSE checkpoint, the protected header holds `cll-continuity = [status,
  SHA-256 of the checkpoint's Sig_structure]` under the private-use label -65538 (the
  placeholder for the label IANA is to assign), replacing the earlier map: status 0 for a
  log's first checkpoint, status 1 once continuity is checked, and nothing otherwise. `iat`
  is required in every Receipt. A checkpoint whose log did not grow (`prev_size` equal to
  `log_size`) is accepted and checked against the state alone. A byte-for-byte resubmission is
  answered with the earlier Receipt before any check; the same checkpoint signed again, while
  it still equals the state, is registered with a new `iat` and no `cll-continuity`, and is
  refused with no Receipt once the state has advanced. New table `checkpoint_statements`
  (created on start). A resubmission whose Receipt was pruned (`CAPSULE_ANCHOR_ENTRY_RETENTION`) is
  refused as a duplicate (409, `code: duplicate_statement`); every COSE checkpoint gets a Receipt of its own, one whose digest was first
  registered on `/register` included. A checkpoint registered before this change has no recorded
  identity, so posting it again is checked as a new submission (a growth checkpoint behind the
  state is refused, 409) instead of answering with its old Receipt. The -04 wire form itself is under Added (#170).
- **The `opentelemetry-api<1.46` bound is now `!=1.46.0`, and the fastapi floor is 0.165.2.**
  opentelemetry-api 1.46.1 restored the positional `get_logger` call that 1.46.0 broke, and
  fastapi 0.165.2 fixed its OpenTelemetry 1.46 compatibility, so only 1.46.0 stays excluded
  (#151, #158).
- **The witness no longer reads its whole log into memory at startup.** A new instance read
  every log entry as a model in one query before keeping 32 bytes a leaf: 234 MiB at 54,000
  entries and 1,691 MiB at 540,000 in a local profile, so a 512 Mi instance would be killed at
  startup somewhere between about 73,000 and 125,000 entries. The sync now reads 5,000 entries
  a query (102 and 145 MiB) (#138, #132).
- **Consistency proofs come from the cached tree.** `GET /anchor/consistency-proof` copied every
  leaf and rehashed the trees under the instance lock, about 1 s per call in production; it now
  reuses the kept subtree hashes (0.49 ms at 54,000 entries locally). The proof is unchanged
  (#136, #132).
- **A waiting write no longer stalls the instance.** `POST /checkpoints` and
  `POST /countersign/register` ran their registration on the event loop, so one write waiting
  for the writer lock or Postgres held up every other request on the instance; they now run it
  in the thread pool (#140, #132).
- **The hosted-witness monitor also fails at 1,000,000 log entries,** a tripwire on the
  startup memory: 65,000 until the startup change above was deployed (#141), then 1,000,000,
  twice the largest size measured (#132).
- **`GET /anchor/transparency-log` returns at most 1000 entries per response.** This is a
  behavior change for callers that send no `limit`: such a call used to return every entry
  from `after_index` to the tip (about 54,000 at `after_index=0`), and now returns the first
  1000 of them. An optional `limit` (1 to 1000; above 1000 is capped, 0 or less is 400) asks
  for a smaller page. While more entries remain, the response carries
  `Link: <?after_index=K&limit=L>; rel="next"`, which keeps any `capsule_id` filter; follow it
  until it is absent, then poll again from the last `log_index + 1`. The body is still a JSON
  list of the same entries (#133).
- **A cached checkpoint that does not extend the tip is now refused.** A checkpoint whose
  receipt was stored but whose acceptance was never recorded, posted again on
  `POST /checkpoints` while it is ahead of the log's tip, now gets the same continuity check
  as a new checkpoint. If it does not extend the tip it is refused with 409, where it used to
  get its stored receipt back. A client retries or re-anchors it to the witness's tip like any
  continuity 409 (#120).
- **The foreign-accumulator grade is now `observed-only` (was `countersigned-observed`).**
  A witness registers and timestamps a checkpoint; it does not countersign it, so the old
  name described the wrong act. The meaning is unchanged: the signature was checked under
  the pinned key and the commitment registered, and the foreign accumulator was not.
  New receipts sign `observed-only` under protected label -65537. Receipts already issued
  keep their signed `countersigned-observed` bytes and still verify; resubmitting such a
  checkpoint returns that receipt with the grade it carries, and `GET /checkpoints/{log_id}`
  reports the grade that receipt signs. The witness reads both labels as one meaning
  (`submitters.normalize_grade`). The cross-witness conformance checker accepts the old
  label as an expected value; its grade check, now named `witness_grade`, compares the
  configured grade, not the label a receipt signs.
- **Root page wording.** "Never quietly dropped or rewritten" and "append-only guarantees"
  now say what a verifier can actually establish: a rewrite or removal would be detectable
  from the proofs. "Operational guarantees" is now "Operational".

### Removed

- **`anchoring/sql_store.py` (`SqlLogStore`).** The SQLAlchemy store was never imported, its
  SQLAlchemy dependency was never declared, and it lacked the `writer_lock` the service now
  needs. `PostgresLogStore` in `anchoring/store.py` stays the production store (#134).

### Fixed

- **A refused or dropped Postgres connection is retried within a bound** (capsule-anchor#167).
  A reconnect now backs off for up to 10 seconds, so a short database maintenance no longer
  turns into 500s. Past the budget a request answers 503 with `Retry-After`, except that
  a failure while taking the write lock, or inside a write, replays nothing and answers 429 with
  `Retry-After`.
- **Countersign accepts a withheld bundle that states `payloads_mode: "selected"`.** A
  withheld bundle with records may state `"none"` or `"selected"`; capsule-cli's
  digests-only `bundle` and `capsulectl deal report --withheld` write `"selected"`, which
  was refused with HTTP 422. It is now accepted when it discloses nothing: no
  `disclosures` (not even an empty one), no `disclosure_record`, no member outside the v2
  core and no extension other than an exact `producer-key/v1`. Every other mode stays refused (#121).
- **Concurrent appends no longer answer 500.** Instances took the next log index from
  `COUNT(*)` under a per-process lock, so two instances could take the same index and the
  second request failed on `log_entries_pkey`. A registration now runs under a Postgres
  advisory lock across instances; an index taken anyway, or a 10-second wait for the lock,
  answers 429 with `Retry-After`. The locked section is one transaction: a connection that
  drops inside it also answers 429 and rolls the whole registration back, and one whose
  commit landed left its receipt, so a retry gets that receipt, not a second leaf. Closes
  the server-side half of #109.
- **A retried checkpoint now records its missing read-back and can establish a missing tip.** On Postgres, a
  retry of a checkpoint on another instance waits for the first acceptance to commit (the
  #109 writer lock), and the checkpoint's read-back record now commits in the same
  transaction as its receipt and tip, so a concurrent retry no longer stores an empty
  continuity grade over it. On every store, a JSON checkpoint whose receipt was stored but whose
  acceptance was never recorded (its digest registered on `/register` first, or an
  acceptance that failed after storing the receipt) now establishes the log's tip on its next
  `POST /checkpoints` when the log has none, and answers with the stored receipt. A JSON
  checkpoint carries no consistency proof, so for a log that already has a tip the tip stays
  where it was: one ahead of it is graded `registered`, and one at or behind it answers with
  its stored receipt and no grade (#120).
- **A registration no longer reads the whole log.** Each one read every log row two or
  three times and rehashed the whole tree. The service now keeps the tree per process,
  reads only new entries, and keeps the hashes of complete subtrees, so a receipt, a tree
  head, `/health` and the inclusion proof cost about log N hashes.

### Security

- **A log's last checkpoint answers only its own key.** `GET /checkpoints/{log_id}` now
  returns the checkpoint's size, root, time, receipt and the rest of the record only to a
  read signed with the log's own checkpoint key (`Checkpoint-Read-Time` and
  `Checkpoint-Read-Signature` headers); an unsigned read gets only `log_id` and
  `equivocations`, and a wrongly signed one gets 403. Every answer is `Cache-Control:
  no-store`. Before, anyone who learned a log id could poll how often the log was stamped.
  Closes #110.
- **An unenrolled log id is bound to its key.** Once the witness holds a checkpoint for an
  unenrolled log id, `POST /checkpoints` refuses a checkpoint for it signed by another key
  (403, `log_key_mismatch`) before any continuity check, so the refusal names no size, root
  or time and a stranger can no longer read a log's tip from a 409 or plant equivocations
  under its id. A log that changes key starts a new log id or enrolls; enrolled logs follow
  their pin. The legacy `mmr-checkpoint` statement path takes only a log's first checkpoint
  under every consistency-proof policy, and its refusal no longer names the tip.
- **Upgrade note:** a watcher built for the old answer reads the unsigned answer as a log
  whose size went to zero. Upgrade such a watcher to sign its read with the log's key before
  deploying this witness. The binding uses the key already stored in each log's continuity
  tip, which before this change could be an earlier key: before deploying, check that the
  logs you depend on are bound to the key that signs them now (OPERATOR_GUIDE, "Before
  deploying the log-to-key binding").

## [0.1.7] — 2026-11-25

### Fixed

- **`PolicyModule.check` is typed for what it may return.** Its return type is now
  `Sequence[CheckResult | Mapping[str, object]]` (it said `list[CheckResult]`), and COUNTERSIGN.md
  §7 says the same. The result validation moves to `policy.module_results` and
  `policy.ModuleResultInvalid` (`recompute.ModuleResultInvalid` still imports).
  `checks.profile_conformance` called without precomputed results now validates the same way:
  a mapping result counts as coverage, and a word outside the five raises `ModuleResultInvalid`.
  Closes #106.

## [0.1.6] — 2026-11-25

### Fixed

- **A policy module may return its results as mappings again.** `PolicyModule.check` returns
  `[{name, result, detail}]`; since #101 the router accepted only this package's `CheckResult`
  model and answered a module's `dict` results with a 502, which broke capsule-engine's countersign
  module (its results are a `dict` subclass). A mapping is now validated the same way as a
  `CheckResult`: a result word outside the five, a missing or non-string name, or any other type
  is still a 502 naming the check.

## [0.1.5] — 2026-11-25

### Fixed

- **Every COSE Receipt now carries `iss`, `sub` and `kid` (RFC 9943 Section 6).** The protected
  CWT claims gain `iss` (`did:web:<CAPSULE_ANCHOR_PUBLIC_HOST>`, the DID the instance publishes) and
  `sub` (the registered statement's own CWT subject, else its `entry_hash`) beside `iat`, and the
  protected header gains `kid` (4), the authority key's `key_id`. Receipts already issued are
  unchanged, and a re-submitted statement still gets its first receipt. Found by an outside
  interop (case 06). Closes #103.
- **A policy-module result outside the five-word vocabulary now answers 502, not 500.** A module
  result that is not a valid `CheckResult` (a word such as `match`, a foreign type, or a non-iterable return) is refused
  with HTTP 502 naming the profile, the check and the offending word. The vocabulary and the
  Statement model are unchanged. Closes #99.

## [0.1.4] — 2026-11-19

### Changed

- **A countersign disclosure is accepted only for kinds the named profile's module reads.** A
  `disclosures` overlay on a request naming no profile, or on a record kind the profile's
  policy module does not list in its new optional `reads_disclosed_kinds`, is refused (422).
  `capsule_anchor.countersign.policy.DisclosureRefused` is now the base of a module's refusal
  and the router catches it, instead of matching a class by name; a module package's own
  refusal must subclass it. A module that declares nothing reads no disclosure. Closes #97.

## [0.1.3] — 2026-11-17

### Changed

- **Deployment docs only.** `deploy/DEPLOY.md` documents
  `CAPSULE_ANCHOR_COUNTERSIGN_DISCLOSABLE_KINDS` (#98). No code change from 0.1.2.

## [0.1.2] — 2026-11-17

### Added

- **Countersign accepts an opt-in disclosure of configured record kinds.** A countersign
  request's bundle may carry a `disclosures` overlay holding only the `agent_input` of records
  whose `action_type` is listed in the new `CAPSULE_ANCHOR_COUNTERSIGN_DISCLOSABLE_KINDS`
  (empty by default, so nothing is disclosable until the deployer sets it), each matching the
  digest its record sealed (capsule-engine#160, ruling (b)). Any other disclosure, or a mismatching one, is refused (422), as is a disclosure a policy
  module refuses (`DisclosureRefused`). Bundles without the overlay behave as before. Closes #95.
- **`CAPSULE_ANCHOR_STORE_EMBEDDED_PAYLOADS` (`off` | `on`) and
  `CAPSULE_ANCHOR_EMBEDDED_PAYLOAD_MAX_BYTES` (default 1024).** The operator's registration policy
  for embedded payloads; malformed values fail startup.
- **`GET /transparency/registration-policy`.** Publishes the registration policy and the service's
  privacy posture (what it stores, what leaves it, for this instance's configuration); `/health`
  carries `embedded_payloads`.
- **`CAPSULE_ANCHOR_REQUIRE_CONSISTENCY_PROOF` = `off` | `warn` | `enforce` (default `warn`).**
  After a native CLL log's first accepted checkpoint, a later checkpoint for that `log_id`
  with no `consistency_proof` is registered (`off`), registered with a
  `consistency_proof_required would-refuse` warning and a per-`log_id` count (`warn`), or
  refused with 409 and `code: consistency_proof_required` (`enforce`). The refusal tells a
  node that lost its local log state to start a new `log_id`. The `mmr-checkpoint`
  statement path on `/transparency/register-statement` carries no proof, so it follows
  the same setting for a `log_id` already held (sharing the tip with `POST /checkpoints`):
  only a log's first checkpoint registers there under `enforce`, with the same 409 code
  and a message pointing to `POST /checkpoints`. Foreign accumulators
  (enrolled `accumulator: foreign`, COSE or JSON wire) are exempt: they stay
  `countersigned-observed`. An unknown value fails startup.
- **Public-log rail: publish this witness's own STHs to Sigstore Rekor
  (`public_log/`, off by default via `CAPSULE_ANCHOR_PUBLIC_LOG=rekor|none`)**: a
  scheduled background publisher (default every 300s, never inline on
  `/checkpoints`/`/register`/`/anchor/anchor`) submits the current Signed Tree Head
  as a `hashedrekord` entry — only `tree_size`/`root_hash`/`timestamp` ever leave,
  never capsule content. At most once per `tree_size`, persisted idempotently
  (`public_log_receipts` table, SQLite + Postgres). Failures never raise into a
  request path — logged, counted, persisted to `public_log_failures` for audit;
  `/health` reports `"public_log": "degraded"` after 12 consecutive failures without
  ever flipping the top-level `ok`. New surfacing: `GET /anchor/public-log/latest`,
  `GET /anchor/public-log/entries?since=`. `CheckpointStampResponse` gains a
  `public_log` field (`{backend, uuid, log_index, sth_tree_size}`, `null` until a
  publication covers the checkpoint's tree_size); the COSE receipt carries the same
  evidence in its **UNPROTECTED** header only (label 397) — every receipt's
  PROTECTED content and signature are byte-for-byte unchanged whether or not the
  rail is enabled. Startup refuses `CAPSULE_ANCHOR_PUBLIC_LOG=rekor` with an
  ephemeral signing key. See `docs/architecture/18-public-log-anchor.md`.
- **Enrolled external checkpoint submitters (`submitters.py`)**: `POST /checkpoints` gains a
  config-driven allowlist (`packages/capsule_anchor/config/checkpoint_submitters.json`,
  committed, never hand-edited on the box) pinning a specific `log_id` (CWT `iss`) to a
  specific Ed25519 key. For an enrolled `log_id`, verification uses ONLY the pinned key — the
  envelope's self-asserted `kid` is ignored — closing the impersonation gap where anyone could
  mint a stamp claiming someone else's `log_id` by self-signing. Every non-enrolled `log_id`
  keeps the pre-existing open self-asserted-`kid` behavior, unchanged. `CheckpointStampResponse`
  gains a `grade` field (`null` for non-enrolled submissions), `"mmr-verified"` or
  `"countersigned-observed"` for an enrolled submitter depending on its configured
  `accumulator` — a foreign accumulator is honestly labeled distinct from an MMR-verified one
  and is never checked for internal consistency (v1 scope). Each enrolled entry also gets its
  own `rate_limit_per_min`, additive to the existing global limiter. First entry: the AgenTrust
  trace registry (`trace-registry/v1`, foreign accumulator).
- **Witness-host canonical routes, `POST /checkpoints` (default) + `POST /register`
  (opt-in)**: single-host reconciliation (2026-08-27) of the checkpoint-only witness
  surface added in `witness-checkpoint-only-stage1`. `/checkpoints` is a rename of that
  PR's `POST /v1/checkpoint` (never documented, never called by any client — renamed
  outright, no dual-mount) to its canonical witness-host name: accepts a CLL
  `CheckpointRecord` verbatim, refuses anything else with a named `400`, verifies the
  checkpoint's own Ed25519 signature before ever counter-signing (`401` on failure), and
  is stage-1 stateless. `POST /register` is the new canonical name for the existing
  `POST /v1/digest` digest-registration surface (same handler, kept as a legacy alias) —
  the explicit opt-in, plain-SCITT-interop per-record registration path. Privacy is now
  enforced at the ROUTE level, not a host-level gate: both routes are always reachable on
  one deployment.
- **Checkpoint witness surface**: `POST /transparency/register-statement` now
  auto-recognizes a self-declared `artifact_type: mmr-checkpoint` payload (no new route)
  and checks it against the log's last-witnessed checkpoint for its `log_id` before
  co-signing — monotonic size + chain-linkage, honest `"first-seen"` grading for an
  unknown `log_id`, and a `409` (never co-signed) on rollback/fork. Response gains a
  `checkpoint_witness` field (`null` for non-checkpoint statements).

### Changed

- **The checkpoint witness accepts the CLL -02 constant `sub`.** `POST /checkpoints` now accepts a CWT
  `sub` equal to the log id (`iss`), as checkpointed-local-log -02 requires, and still accepts the
  pre-02 `<iss>#<log_size>`; any other `sub` is refused as before. Closes #93.
- **The countersign/v1 golden vector now carries a v2 Evidence Bundle.** Its bundle was a shape
  `parse_bundle` refuses; it is regenerated from a real v2 bundle, so the entry, statement,
  digests and the pinned SHA-256 changed. The entry and statement formats did not change.
  Copies in other repositories are refreshed in their own PRs.
- **A Signed Statement's embedded payload is stored detached by default.** On
  `/transparency/register-statement`, a statement naming a CWT `sub` used to keep its embedded
  payload as submitted in the subject index. Now the service keeps the payload only when the
  statement was made over a hash (the RFC 9943 §6.2 hash envelope, or a 32-byte `capsule_id`
  under the AAC capsule-id content type); for any other payload it keeps only the SHA-256.
  `GET /transparency/statements` returns a new `payload_form` (`digest`, `sha256` or
  `embedded`; `null` for rows stored before). Receipts are unchanged. Existing rows are not
  rewritten: new registrations only.
- **`entry_hash` derivation (entry-identity-second-rule-sweep, Option 1)**: now
  `SHA256(Sig_structure)` — malleability-immune — for any submitted statement that decodes
  as a COSE_Sign1 with an embedded payload; unchanged (`SHA256` of the raw bytes) for
  everything else, including `/v1/digest`. A signature-malleated resubmission of the same
  signing act now returns the ORIGINAL receipt instead of minting a second CT leaf. A
  dual-lookup window keeps statements registered before this change resolving as the same
  entry. `RegisterStatementResponse` gains an `entry_hash_scheme` field
  (`"sig_structure"` | `"legacy"`) signaling which derivation produced `entry_hash`.

### Removed

- **`WITNESS_ONLY` deployment mode**, added in `witness-checkpoint-only-stage1` for a
  separate checkpoint-only `capsule-witness` Cloud Run deployment — that plan is
  superseded by the single-host, two-route model above (one deployment answers both
  `/checkpoints` and `/register`, differentiated by route rather than a host-level env
  gate). The env var is now a no-op; no separate deployment is planned.

### Fixed

- **Public-log rail: submit a Rekor `dsse` entry, not `hashedrekord`.** Public Rekor
  verifies an Ed25519 `hashedrekord` signature as Ed25519ph over a SHA-512 digest, so the
  rail's plain-Ed25519 `hashedrekord` would be refused on every tick and `/health` would
  sit at `"public_log": "degraded"` with no receipt. The rail now sends a `dsse` envelope
  whose payload is the STH bytes, signed over the DSSE pre-authentication encoding by the
  same authority key. Rekor stores only hashes. Still only `tree_size`/`root_hash`/`timestamp`
  leave. `RekorPublicLog(sign=...)` selects `dsse`; without `sign` it still builds
  `hashedrekord`.

### Security

- **`countersign/v1` signatures now cover the signer and the statement.** The
  signing input is
  `UTF8(JCS({"over": over, "signer": signer, "statement": statement, "type": type}))`;
  previously it was the bundle digest alone, which left every check result in
  `statement`, and the signer's `id`, unauthenticated. The receipt's log entry is now `SHA-256(JCS(statement))` (was
  sorted-key compact JSON). Entries signed before this change do not verify under
  the new signing input. Golden vector:
  `packages/tests/countersign/vectors/countersign-v1.json`.

## [0.1.1] — production hardening

### Changed

- **Fail-closed startup**: the service now refuses to start unless both a signing key
  (`CAPSULE_ANCHOR_SIGNING_KEY` / `CAPSULE_ANCHOR_SIGNING_KEY_FILE`) and a durable store
  (`CAPSULE_ANCHOR_DATABASE_URL`) are configured. Silent in-memory storage and ephemeral
  key generation are blocked by default; each requires an explicit dev-only opt-in env var.
- `CAPSULE_ANCHOR_INSECURE_EPHEMERAL_KEY=1` — dev escape hatch that allows an ephemeral
  signing key (set automatically in the test suite via `conftest.py`).
- `CAPSULE_ANCHOR_INSECURE_IN_MEMORY=1` — dev escape hatch that allows volatile in-memory
  storage (set automatically in the test suite via `conftest.py`).
- `deploy/DEPLOY.md` updated: Postgres Cloud SQL setup, HA configuration
  (`--min-instances=1 --max-instances=10`, `--max-instances=1` removed), fail-closed env
  var table, link to key management doc.
- Root page live-log strip now includes an "Early access" label noting initial test
  submissions.

### Added

- `deploy/KEY-MANAGEMENT.md`: key rotation story (old key verifies historical receipts,
  new key signs forward), GCP KMS path sketch, `did:web` history approach for post-rotation
  verification.
- `TestFailClosed` test class: 4 tests verifying fail-closed behaviour and opt-in paths.
- `packages/tests/conftest.py`: session-level dev escape hatches so the test suite runs
  without a real Postgres URL or signing key.

### Security

- `POST /attest/sign` sign-oracle removed (was in v0.1.0 — unauthenticated endpoint
  signing arbitrary bytes with the authority key, enabling receipt/STH forgery).
- `GET /attest/pubkey` and `POST /attest/verify` removed along with the entire
  `/attest/*` HTTP surface. Authority public key remains at `GET /.well-known/did.json`.

### Fixed

- `CAPSULE_ANCHOR_DATABASE_URL` env var name corrected in docs (was incorrectly shown
  as `CAPSULE_ANCHOR_DB_URL` in `DEPLOY.md` and `README.md`).
- README `key_id` was hardcoded to a stale ephemeral value; now points to
  `/.well-known/did.json` for the live value.

[0.1.1]: https://github.com/action-state-group/capsule-anchor/compare/v0.1.0...v0.1.1

## [0.1.0] — alpha

Initial public release: the neutral SCITT Transparency Service layer for the
Agent Action Capsule ecosystem.

### Added

- `POST /v1/digest` — simple digest registration endpoint; accepts
  `{"capsule_id": "<64-hex>"}`, registers through the SCITT CT-log path,
  returns a COSE Receipt. Default endpoint for
  [`capsule-emit`](https://github.com/action-state-group/capsule-emit) via
  `AAC_ANCHOR_URL`.
- `POST /transparency/register-statement` — SCITT Transparency Service
  registration; accepts a COSE_Sign1 Signed Statement (base64), issues a COSE
  Receipt (CBOR tag 18) with RFC 9162 inclusion proof.
- `GET /anchor/sth` — current RFC 6962 Signed Tree Head.
- `GET /anchor/transparency-log` — append-only CT log feed for monitors.
- `GET /anchor/inclusion-proof-ct` — RFC 6962 CT inclusion proof for any leaf.
- `GET /anchor/consistency-proof` — RFC 6962 consistency proof between two sizes.
- `GET /anchor/authority-pubkey` — authority Ed25519 public key for out-of-band
  monitor pinning.
- `POST /anchor/anchor` — countersign a tenant Merkle root and anchor to the CT
  log (agent-action-capsule operator surface).
- `GET /health` / `/healthz` / `/livez` — health check with signing key source.
- Ed25519 authority key loaded from `CAPSULE_ANCHOR_SIGNING_KEY` (Secret
  Manager, env var, or file); falls back to ephemeral key with loud warning.
- In-memory CT log by default; durable SQLite (`db_path=`) and Postgres
  (`[postgres]` extra + `CAPSULE_ANCHOR_DB_URL`) options.
- Optional RFC 3161 TSA timestamps (`CAPSULE_ANCHOR_TSA_ENABLED=1`).
- Apache-2.0 license; neutrality CI gate; product-free substrate.

[Unreleased]: https://github.com/action-state-group/capsule-anchor/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/action-state-group/capsule-anchor/releases/tag/v0.1.0
