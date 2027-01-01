<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/aac-mark-dark.svg">
    <img src="docs/assets/aac-mark.svg" alt="Agent Action Capsule mark" width="80">
  </picture>
  &nbsp;&nbsp;&nbsp;
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/aac-secretary-bird-dark.svg">
    <img src="docs/assets/aac-secretary-bird.svg" alt="secretary bird" title="secretary bird" width="88">
  </picture>
</p>

<h1 align="center">capsule-anchor</h1>

<p align="center"><b>A neutral SCITT Transparency Service</b> — submit a digest, get an
<a href="https://www.rfc-editor.org/rfc/rfc9162">RFC 9162</a> Certificate-Transparency
COSE Receipt back.</p>

<p align="center">
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/github/license/action-state-group/capsule-anchor"></a>
  <a href="https://github.com/action-state-group/capsule-anchor/actions/workflows/python.yml"><img alt="Build" src="https://img.shields.io/github/actions/workflow/status/action-state-group/capsule-anchor/python.yml?branch=main&label=build"></a>
</p>

<p align="center">
  <a href="https://agentactioncapsule.org">agentactioncapsule.org</a> ·
  <a href="https://agentactioncapsule.org/docs/specifications.html">Read the drafts</a> ·
  <a href="https://agentactioncapsule.org/docs/verify-a-capsule.html">Verify a capsule</a>
</p>

<p align="center"><b>New here?</b> To record what your agent did, start with
<a href="https://github.com/action-state-group/capsule-evidence">capsule-evidence</a>.
To verify records, ask for records or implement the spec, start with
<a href="https://github.com/action-state-group/agent-action-capsule">agent-action-capsule</a>.</p>

**For AI agents:** [llms.txt](https://agentactioncapsule.org/llms.txt) indexes
the project's documentation as plain text.

## Part of Agent Action Capsule

Agent Action Capsule is [proposed to AAIF](https://github.com/aaif/project-proposals/issues/80)
as one project with four verbs: **RECORD** what an agent did, **ASK** another party for exactly
the records you need, **VERIFY** them offline without trusting the sender, and **SHOW** them to
a person. Six repositories carry it:

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/aac-six-repositories-dark.svg">
    <img src="docs/assets/aac-six-repositories.svg" width="440" alt="Four verbs, six repositories. RECORD seals what an agent did, through a hook in its harness: capsule-evidence. ASK asks the other party for exactly the records it needs: agent-action-capsule, capsule-evidence. VERIFY checks records offline, without trusting the sender: agent-action-capsule, checkpointed-local-log, scitt-cose, scitt-payload-binding, capsule-anchor. SHOW lets a person read the same records: the viewers in capsule-evidence and scitt-cose. Highlighted: capsule-anchor, this repository.">
  </picture>
</p>

| Repository | Use it when |
|---|---|
| [capsule-evidence](https://github.com/action-state-group/capsule-evidence) (start here to record) | **RECORD, ASK, SHOW.** You run an agent and want a capsule for each action it takes, sealed through a hook in its harness ([adapters for agent frameworks](https://github.com/action-state-group/capsule-evidence/tree/main/docs/adapters)), or you need to answer another party's request for records. |
| [agent-action-capsule](https://github.com/action-state-group/agent-action-capsule) (start here to verify, ask or implement) | **ASK, VERIFY.** You check capsules someone else made, ask another party for records, or implement the format yourself: verifiers in Python, TypeScript, Go and Rust, and the conformance vectors. |
| [checkpointed-local-log](https://github.com/action-state-group/checkpointed-local-log) | **VERIFY.** Lower-level plumbing: use it directly only when you build your own log layer. An append-only log whose signed checkpoints witnesses check; capsule-evidence already uses it. |
| [scitt-cose](https://github.com/action-state-group/scitt-cose) | **VERIFY, SHOW.** Lower-level plumbing: use it directly only when you build your own receipt layer. A transparency log's receipt that a record is included in it: a COSE Receipt (RFC 9942), as used in SCITT (RFC 9943), and a viewer for the records. |
| [scitt-payload-binding](https://github.com/action-state-group/scitt-payload-binding) | **VERIFY.** Lower-level plumbing: use it directly only when you build your own canonicalization layer. A record declares which canonicalization produced its digest, so anyone holding the content can recompute it. |
| [capsule-anchor](https://github.com/action-state-group/capsule-anchor) (**this repository**) | **VERIFY.** You want to run your own Transparency Service that witnesses checkpoints. Optional: anyone can run it, and using it is not required. |

## What it does

`capsule-anchor` implements the
[SCITT Transparency Service (RFC 9943)](https://www.rfc-editor.org/rfc/rfc9943)
(TS) interface, backed by an RFC 9162 (RFC 6962) Certificate-Transparency
Merkle tree:

1. **Register** a SHA-256 digest (or a full COSE_Sign1 Signed Statement) into
   the append-only CT log.
2. **Receive** a COSE Receipt — a COSE_Sign1 (CBOR tag 18) carrying an RFC 9162
   inclusion proof, signed by a stable Ed25519 log signing key.
3. **Verify offline** with
   [`agent-action-capsule`](https://github.com/action-state-group/agent-action-capsule)
   or any SCITT-compatible verifier — the receipt proves the digest was in the
   log at a given tree size, without trusting the anchor service itself.

What it keeps is what callers submit: digests, checkpoints (signed commitments
to a log), and Signed Statements. Nothing leaves it unless the operator turns
it on: its own signed tree heads to an external public log, a root's hash to an
RFC 3161 timestamp authority, or whatever an installed extension adds.
A Signed Statement's embedded payload is stored detached (only its SHA-256)
unless the statement was made over a hash; submit a statement over a hash and
keep the content yourself. The policy is published at
[`/transparency/registration-policy`](#data-what-is-stored-and-what-leaves).

---

## Quick start

Three steps to run it on your own machine:

**1. Install:**

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install capsule-anchor
```

**2. Start it locally**, with a new signing key and in-memory storage:

```bash
# A signing key: keep it, it is your
# service's identity.
KEY=$(python3 -c 'import secrets
print(secrets.token_hex(32))')
# Local only: in-memory storage loses
# the log on restart.
CAPSULE_ANCHOR_SIGNING_KEY=$KEY \
CAPSULE_ANCHOR_HOST=127.0.0.1 \
CAPSULE_ANCHOR_PUBLIC_HOST=localhost \
CAPSULE_ANCHOR_INSECURE_IN_MEMORY=1 \
capsule-anchor
```

**3. Check it**, from a second terminal:

```bash
curl -s localhost:8000/health
```

It answers `"ok":true` with the service's `key_id` and `"storage":"memory"`.

To run it for real, see [Self-host](#self-host).

---

## Public instance

```
https://witness.agentactioncapsule.org
```

A "witness" here is a SCITT Transparency Service registering checkpoint statements under
a consistency Registration Policy ([RFC 9943](https://www.rfc-editor.org/rfc/rfc9943)).
The policy is published in [`OPERATOR_GUIDE.md`](OPERATOR_GUIDE.md#registration-policy).

**One service, two vocabularies of route.** `witness.agentactioncapsule.org` is the
checkpoint/CLL-primary name: `POST /checkpoints` is the default route every
`capsule-evidence` client registers against; `POST /register` is the explicit opt-in,
plain-SCITT-interop digest route. `anchor.agentactioncapsule.org` (and
`ts.agentactioncapsule.org`) CNAME onto the exact same Cloud Run service — same signing
key, same database, no server-side role flag — and keep answering the legacy routes
(`/v1/digest`, `/transparency/register-statement`, `/anchor/*`) for existing callers.
See [Witness host: checkpoints vs. registration](#witness-host-checkpoints-vs-registration)
below for the full picture, and `deploy/DEPLOY.md` for the DNS mapping.

- Public, unauthenticated — for every `log_id` NOT in the enrolled-submitter allowlist
  below, which is every `log_id` today except two.
- Stable Ed25519 log signing key; resolve the current `key_id` at [`/.well-known/did.json`](https://witness.agentactioncapsule.org/.well-known/did.json)
- Interactive API docs: [`/docs`](https://witness.agentactioncapsule.org/docs)
- Health: [`/health`](https://witness.agentactioncapsule.org/health)
- **Rate limit**: 300 POST registrations/minute globally — abuse control, not a metering
  quota. The limiter is per-process; a multi-instance deployment's effective limit is
  `300 × instance count` unless a cluster-wide layer (Cloud Armor) is added in front — see
  `deploy/DEPLOY.md`. Exceeding the limit returns `429`.

### Enrolled external checkpoint submitters (`/checkpoints`)

`POST /checkpoints` (above) is open by default: any COSE_Sign1 checkpoint verifying under the
key its own `kid` names is signed and receipted, for any `log_id`. For ML-DSA-65 and ML-DSA-87 the
`kid` is the key's thumbprint and the key is sent in a `Checkpoint-Key` header. A stored `key_id`
alone does not say which kind it is: read the statement's `alg` (see
[`OPERATOR_GUIDE.md`](OPERATOR_GUIDE.md#registration-policy)). A NAMED external log can
additionally be **enrolled** — a config-driven allowlist (`packages/capsule_anchor/config/checkpoint_submitters.json`,
committed, never hand-edited on the deployed box) pins a specific
`log_id` (the CWT `iss`) to a specific Ed25519 or ML-DSA key. For an enrolled `log_id`, verification uses
ONLY the pinned key, so a stranger cannot mint a stamp
for an enrolled identity by self-signing with an arbitrary key. Every other `log_id` is
unaffected and keeps the open behavior above.

An enrolled entry's stamp additionally carries a `grade`:

| `grade` | Meaning |
|---|---|
| `mmr-verified` | The submitter's commitment is our own CLL MMR peaks-and-root scheme, which this witness fully understands. |
| `observed-only` | The submitter's commitment is a FOREIGN accumulator this witness does not independently verify — it checks the signature under the pinned key, then registers and timestamps the submitted commitment bytes. **Never equivalent to `mmr-verified`** — this witness does not check a foreign log's own consistency proofs (out of scope for v1). Receipts issued before this label replaced `countersigned-observed` keep that older label, which means the same thing. |

Each enrolled entry also gets its own `rate_limit_per_min`, enforced in addition to (not instead
of) the global 300/min budget above.

Currently enrolled (`packages/capsule_anchor/config/checkpoint_submitters.json`):

- `trace-registry/v1`, the AgenTrust trace registry: a foreign accumulator
  (`observed-only`), submitted in the JSON wire form.
- `asg-selftest/v1`: a self-operated test log of this service's operator, a
  native CLL MMR (`mmr-verified`), submitted as COSE.

---

## Witness host: checkpoints vs. registration

| We say | The route | What it does |
|---|---|---|
| **checkpoint witnessing** (default) | `POST /checkpoints` | Registers a CLL checkpoint (a signed snapshot of your whole log). This is the only route a default `capsule-evidence` client ever calls — it structurally cannot register anything else (see below). |
| **record registration (legacy)** — opt-in route on the witness host (SCITT-interop) | `POST /register` (canonical) / `POST /v1/digest` (legacy alias) | Registers ONE record's digest and returns a full SCITT Receipt for it — the plain-SCITT-interop case. Never called by any default `capsule-evidence` path; pinned by a no-egress CI test on the client. |

A bundle (capsule + inclusion proof + stamped checkpoint) is already per-record proof —
`/register` exists for verifiers that require a per-record SCITT Receipt specifically, not
as an upgrade path from a checkpoint stamp.

**Privacy is enforced at the route level, not the host level.** Both `/checkpoints` and
`/register` are always reachable on this one service; there is no host-level allow-list
that hides `/register`. What keeps a default `capsule-evidence` process's egress
checkpoint-only is (1) `/checkpoints` itself refuses any non-checkpoint artifact with a
named error before any signature check or log write, and (2) the client never calls
`/register` from its default `seal()` path — a fact enforced by a CI test, not just
documentation.

---

<a id="quick-start-with-capsule-emit"></a>

## Point capsule-evidence at a witness

[`capsule-evidence`](https://github.com/action-state-group/capsule-evidence) contacts no
witness until you name one: there is no default. Name this service (the public
instance, or your own) for its checkpoint witnessing:

```bash
# the public instance, or your own host
W=https://witness.agentactioncapsule.org
export CAPSULE_WITNESS_URL=$W
# A SQL ledger sends only to a witness
# whose key is in a witnesses.json:
# save capsule-evidence's, which lists
# the public instance
curl -fsSLo witnesses.json \
  https://raw.githubusercontent.com/action-state-group/capsule-evidence/main/witnesses.json
export CAPSULE_WITNESS_DIRECTORY=$PWD/witnesses.json
python your_script.py
```

or pass `witness_url=` to `seal()`. On a SQL ledger, which is capsule-evidence's
default, the URL alone is not enough: it sends a checkpoint only to a witness whose
key is in the `witnesses.json` that `CAPSULE_WITNESS_DIRECTORY` names, and a witness
with no key there gets nothing. The file the block saves is capsule-evidence's own
[`witnesses.json`](https://github.com/action-state-group/capsule-evidence/blob/main/witnesses.json),
which lists the public instance; for your own host, add its key in the same format.

The per-record `/register` route is the legacy opt-in. Turn it on with
`CAPSULE_ANCHOR=legacy-on` or `seal(payload, anchor=True)`, and name the endpoint
with `AAC_ANCHOR_URL=https://your-host` or `anchor_url=`: the host's base URL, since
the client adds its own paths. The endpoint alone registers nothing. See
[capsule-evidence's README](https://github.com/action-state-group/capsule-evidence#readme)
for both.

---

## Registration Policy and Issuer Binding

### Open registration policy (public instance)

The public instance at `anchor.agentactioncapsule.org` runs an **open registration
policy**: any Signed Statement is accepted regardless of the issuer's identity or signing
key. No authentication of the `iss` claim is enforced at registration time. This is
intentional for a public neutral service — the log is append-only and the receipt
guarantees temporal inclusion; it does not attest issuer provenance.

Production deployments SHOULD enforce issuer binding. The open policy is explicitly stated
here so that relying parties know not to interpret a receipt from the public instance as a
guarantee that the issuer was authenticated.

The policy is open as to who may submit. The checkpoint paths additionally check what is
submitted: a checkpoint that claims to extend an earlier one is registered only if that
claim is consistent with the last checkpoint registered for the same log. That consistency
check is part of the published Registration Policy — see
[`OPERATOR_GUIDE.md`](OPERATOR_GUIDE.md#registration-policy) for exactly what is checked on
each path.

### Supported issuer-binding patterns

Three patterns are defined for binding the `iss` claim in a Capsule's CWT protected header
to a verifiable signing key:

1. **did:web**
   - *What the TS verifies:* Resolves `iss` as a DID URI at registration/verification time to obtain the current signing key; verifies COSE signature against that key.
   - *Stable identifier:* DID URI (resolution is live — no pinned cert expiry).
   - *Trust anchor:* DID document (resolution-at-verification).
2. **x5chain**
   - *What the TS verifies:* Validates the certificate chain in the COSE `x5chain` protected header; leaf's public key MUST match the signing key; chain MUST terminate at a configured CA trust root.
   - *Stable identifier:* `iss` distinguished name or subject URI (RP decision).
   - *Trust anchor:* Pinned CA trust root.
3. **SPIFFE SVID**
   - *What the TS verifies:* Variant of x5chain: the leaf certificate MUST carry a SPIFFE ID URI in its Subject Alternative Name; `iss` MUST equal that SPIFFE ID URI; chain terminates at a SPIFFE trust bundle (not a generic CA store).
   - *Stable identifier:* SPIFFE ID URI (`spiffe://trust-domain/path`) — persists across SPIRE-managed certificate renewals.
   - *Trust anchor:* SPIFFE trust bundle.

All three patterns share the same verification entry point: establish the issuer's current
public key, then verify the COSE signature. They differ in how the key is obtained and
what makes the issuer identifier stable across key rotations.

### Degraded assurance for bare kid

A Capsule whose signing key is a bare, unresolvable `kid` with no `x5chain` and no
resolvable DID maps to a **degraded assurance grade** in the registration policy. This
state MUST be reported explicitly — it is not a silent pass. A relying party that requires
issuer authentication SHOULD reject or flag Capsules in this state.

### No cross-pattern substitution

Each pattern is verified under its own trust rules. A did:web resolution result does not
satisfy x5chain trust-chain verification, and neither satisfies SPIFFE trust-bundle
verification. A registration policy MUST NOT treat a successful verification under one
pattern as equivalent to verification under another.

### SPIFFE SVID — third binding type

SPIFFE SVID is the third issuer-binding type alongside did:web and x5chain. The mechanism
sketch — including how the X.509-SVID chain is carried in `x5chain`, why the SPIFFE ID
persists across SPIRE-managed short-lived cert rotations, and the representation discipline
for content-addressing the DER cert bytes — is expected to land in a dedicated profile spec.

---

## API

### `/checkpoints` — checkpoint witnessing (default, witness host)

```bash
W=https://witness.agentactioncapsule.org
CT=application/cll-checkpoint+json
curl -s -X POST $W/checkpoints \
  -H "Content-Type: $CT" \
  -d @- <<'EOF' | python3 -m json.tool
{"v":1,"kind":"mmr_checkpoint",
 "log_id":"...","mmr_size":100,
 "root":"<64-hex>",
 "prev_size":0,"prev_root":"",
 "key_id":"<64-hex pubkey>",
 "timestamp":"2026-08-27T00:00:00Z",
 "signature":"<hex>"}
EOF
```

The body is a COSE_Sign1 checkpoint (the default wire form). The JSON form shown
above is accepted only with `Content-Type: application/cll-checkpoint+json`, and
only for a `log_id` enrolled with the JSON wire form (see the enrolled submitters
above); any other `Content-Type` is parsed as COSE.
In the JSON form, a `log_id`, `key_id` or `timestamp` that contains U+0000 (NUL) or a
lone surrogate is refused (400).

A COSE checkpoint is read in the wire form of `draft-mih-scitt-checkpointed-local-log-03` or in the
form earlier revisions used. The protected `content_type` may be absent or
`application/cll-checkpoint+cbor`; any other value is refused. A log is the pair (`iss`, `sub`)
of the CWT claims, with `sub` constant (`draft-mih-scitt-checkpointed-local-log-03`): state,
deduplication and read-back are per pair, while enrollment, key pinning and the per-submitter
rate limit stay with `iss`. The key the witness holds a log under (`log_id`) is:

| CWT `sub` | `log_id` | Read back at |
|---|---|---|
| `iss`, or the pre-02 `iss#<log_size>` | `iss` | `GET /checkpoints/{iss}` |
| `iss/logs/<N>` | the `sub` | `GET /checkpoints/{sub}` |
| anything else | `iss`, U+001F, `sub` | `GET /checkpoints/{iss}?sub={sub}` |

An empty log is accepted: `log_size` 0 and `prev_size` 0 with zero-length `commitment` and
`prev_commitment` byte strings and no `consistency_proof`. It becomes the log's state, and the next
checkpoint extends it with `prev_size` 0 and no proof.

Refused, each on purpose (400):

- `iss#<M>` where `M` is not `log_size`: such a `sub` changes with the log, so reading it as
  constant would split one log in two. The draft permits a constant `sub` of this shape; this
  witness does not accept one.
- No `sub`, or an empty one.
- U+001F in `iss`, which joins the two parts of a `log_id`.
- U+0000 (NUL) in `iss`, `sub` or the `issued_at` claim, in any row of the table: Postgres text
  cannot hold it, so every store refuses it.
- A `log_id` over 1024 bytes of UTF-8, in any row of the table. This is an acceptance limit of
  this witness, not of the draft: the `log_id` is a database index key.
- For a `sub` of the last row: a control character in `iss` or `sub`; a `sub` longer than 256
  bytes of UTF-8; `iss` or `sub` that is not a CBOR text string. The text-string rule applies to
  an empty-log checkpoint too.
- An empty log of an enrolled foreign accumulator: this witness only observes its commitment, and
  it is not a CLL log with an empty state.
- `log_size` 0 in the JSON wire form and the `mmr-checkpoint` statement, which are not the CLL
  wire form and are unchanged.

A `/logs/<N>` or `?sub=` log is read back under the key that signed the checkpoint returned (an unenrolled one under the key it is bound to); only an exact enrolled `log_id` reads under its pin. `commitment` and `prev_commitment`
are the peaks concatenated, tallest first (or, as before, a CBOR array of them), and
`consistency_proof` is the bstr `[prev_size, log_size, paths, right-peaks]` (or, as before, a CBOR
map). A checkpoint in the -03 encoding is held to checks 5 to 8 (an optional `leaf_count` is the entry count of its size; a zero-length `prev_commitment` byte string for a first checkpoint): a log that grew from a non-empty
state carries a proof that takes `prev_commitment` to `commitment`, verified from the checkpoint
alone and also for a log this witness has not seen, and any other checkpoint carries none; and
it is never let through on a missing proof: its `prev_size`/`prev_root` must equal this witness's
state for the log. For every log that is not an enrolled foreign accumulator, `commitment` and
`prev_commitment` must have the number of peaks a log of `log_size`, respectively `prev_size`,
has, and both sizes must be complete MMR sizes; anything else is refused with 400.

Accepts a CLL (Checkpointed Local Log, `draft-mih-scitt-checkpointed-local-log`)
`CheckpointRecord` verbatim — nothing else. Any other shape is refused with a **named
400** (`NotACheckpointError`) before any signature check or log write; a checkpoint whose
`signature` doesn't verify against `key_id` is refused with **401** and never
signed. This is what makes the route's rejection policy — not a host-level gate —
the thing that keeps a default `capsule-evidence` process's egress checkpoint-only.

Returns:

```json
{
  "receipt_b64": "<base64-encoded COSE Receipt>",
  "entry_hash": "<SHA-256 of the checkpoint digest>",
  "entry_hash_scheme": "legacy",
  "leaf_index": 0,
  "tree_size": 1,
  "continuity_grade": "first-seen"
}
```

**Checkpoint-aware witness (stage 2).** This witness remembers, per `log_id`, the last
checkpoint it accepted, and returns exactly one of three continuity grades — never bare
"witnessed":

| `continuity_grade` | Meaning |
|---|---|
| `first-seen` | This witness has never seen `log_id` before. Nothing to be consistent with; no continuity is implied, even if the log itself has a long history elsewhere. For a COSE checkpoint with `prev_size` 0 the receipt carries `cll-continuity` with status 0; a first checkpoint with `prev_size` greater than 0 (a start of history here) carries none. |
| `registered` | A known `log_id`, but the checkpoint carried no `consistency_proof`, or a copy of an earlier checkpoint signed again, which passes the checks but carries no `cll-continuity`. Registration only. For a native CLL log, a proof-less checkpoint gets this grade only under the `warn` or `off` setting of `CAPSULE_ANCHOR_REQUIRE_CONSISTENCY_PROOF`; under `enforce`, the default, it is refused (409, `code: consistency_proof_required`). A foreign accumulator, or any JSON-wire submitter, is never refused for the proof's absence. |
| `continuity-witnessed` | A known `log_id`, a `consistency_proof` was submitted where the checkpoint has one to carry, and this witness independently verified BOTH that the submitted `prev_size`/`prev_root` equal its own last-accepted checkpoint for `log_id` (fork detection) AND that the proof itself (checked with the neutral CLL core's `verify_consistency` — this witness never builds trees) bridges its last-accepted state to the new one. A checkpoint whose log did not grow (`prev_size` equal to `log_size`), or one in the -03 encoding that grows from the empty log (`prev_size` 0), carries no proof and is checked against the state alone. For a COSE checkpoint this grade puts `cll-continuity` with status 1 into the receipt's protected header. |

A COSE checkpoint's receipt follows the Receipt Requirements of `draft-mih-scitt-checkpointed-local-log-04`. Its protected header always carries `iat`, an untagged integer: this witness's clock at registration, never the checkpoint's `issued_at`. It carries `cll-continuity` = `[status, checkpoint]` under the private-use label -65538 (the placeholder for the label IANA is to assign) only for status 0 (first checkpoint) and status 1 (continuity checked); `checkpoint` is the SHA-256 of the checkpoint's Sig_structure, and the parameter is never listed in `crit`. Every other receipt omits it: a start of history, a `registered` one, the JSON wire form, and a copy of an earlier checkpoint signed again. A byte-for-byte resubmission (the `protected`, `payload` and `signature` byte strings equal) is answered with the earlier registration's receipt before any check, and adds nothing; if that receipt was pruned (`CAPSULE_ANCHOR_ENTRY_RETENTION`) it is refused as a duplicate (409, `code: duplicate_statement`). The same checkpoint signed again, while its `prev_size`/`prev_root` still equal the state, is registered as a new entry with a new `iat` and no `cll-continuity`; once the state has advanced it is refused (409) with no receipt.

The default is `enforce`. A checkpoint registered without a proof never becomes the log's state on `GET /checkpoints/{log_id}`: that read returns the last proven one and lists the others under `unproven`. The hosted witness, `witness.agentactioncapsule.org`, is configured
with `enforce`. For any instance, `consistency_proof.policy` in
`GET /transparency/registration-policy` is the authoritative setting it is running, with what it applies to and what it exempts: a
foreign accumulator (graded `observed-only`) and the JSON wire form are never refused for
the proof's absence.

A checkpoint carrying a `consistency_proof` that fails either check is refused with
**409** — never signed, no log append, treated as evidence of log mutation, never
retried. The response body carries this witness's own last-accepted `(mmr_size, root)` so
an honest client that skipped a cadence can re-prove from the witness's view:

```json
{
  "error": "checkpoint for log_id='...' prev_size/prev_root does not match this witness's own last-accepted checkpoint ...",
  "last_accepted_mmr_size": 100,
  "last_accepted_root": "<64-hex>"
}
```

Under `enforce`, a native log's later checkpoint with no `consistency_proof` (a log that did not
grow carries none and is not refused) is refused
with the same 409 shape plus `"code": "consistency_proof_required"`. A node that lost its
local log state must start a new `log_id`: it cannot prove it extends what this witness
already accepted.

**Honesty.** This service registers checkpoints and, when a consistency proof is
supplied, verifies that the new checkpoint extends the last one it accepted. It is
operated by the party that publishes the specification; independence is yours to assess.
A single witness's `continuity-witnessed` grade describes rewriting relative to *this*
witness's own view only — running more than one independent witness remains the
anti-equivocation lever a single witness's own claim cannot provide.

### `/register` — record registration (legacy: `/v1/digest`), opt-in route (SCITT-interop)

```bash
W=https://witness.agentactioncapsule.org
D=$(echo -n hello | sha256sum \
  | awk '{print $1}')
curl -s -X POST $W/register \
  -H 'Content-Type: application/json' \
  -d '{"capsule_id": "'"$D"'"}' \
  | python3 -m json.tool
```

Returns:

```json
{
  "receipt_b64": "<base64-encoded COSE Receipt>",
  "entry_hash": "<SHA-256 of the raw digest bytes>",
  "entry_hash_scheme": "legacy",
  "leaf_index": 0,
  "tree_size": 1
}
```

**Offline verify:** `entry_hash = SHA256(bytes.fromhex(capsule_id))` — the CT
leaf the inclusion proof covers, reconstructable from the `capsule_id` alone.

`POST /v1/digest` is the same handler under its legacy name, kept for existing callers
registered against `anchor.agentactioncapsule.org`. **This route is opt-in** — a
default `capsule-evidence` client never calls it; see
[Witness host: checkpoints vs. registration](#witness-host-checkpoints-vs-registration).

### SCITT Signed Statement registration

```bash
A=https://anchor.agentactioncapsule.org
curl -s -X POST \
  $A/transparency/register-statement \
  -H 'Content-Type: application/json' \
  -d '{"signed_statement_b64":
"<base64-COSE_Sign1>"}' \
  | python3 -m json.tool
```

Returns:

```json
{
  "receipt_b64": "<base64-encoded COSE Receipt>",
  "entry_hash": "<CT-log entry hash>",
  "entry_hash_scheme": "sig_structure",
  "leaf_index": 0,
  "tree_size": 1,
  "checkpoint_witness": null
}
```

**Entry identifier derivation.** `entry_hash` is `SHA256` of the RFC 9052 SS4.4
`Sig_structure` (the signed-over bytes, excluding the signature) when the submitted bytes
are a well-formed COSE_Sign1 with an embedded payload — `entry_hash_scheme:
"sig_structure"`. This is malleability-immune: an ECDSA signature is not a function of the
signing act (for any valid `(r, s)`, `(r, n−s)` also verifies with no private key needed),
so a signature-malleated re-encoding of the same signed statement now registers as the
SAME entry and returns the ORIGINAL receipt, instead of minting a second leaf. Statements
that aren't a parseable COSE_Sign1 (e.g. the `/v1/digest` surface's raw digest bytes, which
were never a signed structure) keep hashing the raw bytes — `entry_hash_scheme: "legacy"`,
unchanged behavior. `entry_hash` doubles as the CT leaf preimage hex
(`SHA256(0x00 || bytes.fromhex(entry_hash))` is the leaf a monitor recomputes) for
whichever scheme minted that entry — historical leaves keep the scheme they were minted
with; only new registrations of a parseable COSE_Sign1 move to `sig_structure`.

In short, for an entry whose `entry_hash_scheme` is `sig_structure`:

```text
entry = SHA-256(Sig_structure)          # RFC 9052 section 4.4, signature excluded
leaf  = SHA-256(0x00 || entry)          # RFC 9162 leaf hash; the Receipt's inclusion proof is over this leaf
```

**Receipt signature algorithm.** Receipts are signed with Ed25519 and carry COSE `alg` -19
(Ed25519, RFC 9864) in the protected header. Receipts issued before the witness moved to -19
carry -8 (EdDSA, deprecated for Ed25519 by RFC 9864; [issue #92](https://github.com/action-state-group/capsule-anchor/issues/92))
and keep verifying: a verifier reads the `alg` and accepts both. The COSE Keys served by the SCRAPI key
resources name no `alg`, so one key verifies Receipts of either generation. Verifiers that
read these Receipts must be on a release that accepts -19 (upgrade `capsulectl` first). This concerns
Receipts only.

**Checkpoint keys ([#197](https://github.com/action-state-group/capsule-anchor/issues/197)).** An ML-DSA checkpoint's
`kid` is only a thumbprint, so the witness keeps the public key it verified the checkpoint under and serves it at
`GET /checkpoint-keys/{kid}` (an AKP COSE Key; `kid` in hex, 64 characters, or 96 under the CNSA 2.0 profile) and as
`key_b64url` on the signed `GET /checkpoints/{log_id}`. An Auditor recomputes the thumbprint (it must equal `kid`),
verifies the checkpoint under the key, and decides for itself whether that key is the log's producer: the witness
asserts no identity. A checkpoint registered before keys were kept answers 404 until a new registration verifies
under the same key.

**ML-DSA Receipts, for re-anchoring ([#201](https://github.com/action-state-group/capsule-anchor/issues/201)).**
Ed25519 (-19) stays the default. A witness with an ML-DSA-65 Receipt key signs a Receipt under COSE
`alg` -49 when a registration sends `Receipt-Alg: ML-DSA-65` (on `POST /register`, `POST /v1/digest` or
`POST /transparency/register-statement`); any other value is a 400, and a witness without the key answers
501, never an Ed25519 Receipt in its place. Opting in on a statement already registered returns a new
ML-DSA-65 Receipt over the same leaf and registration time, and the same bytes on each later request; the
Ed25519 Receipt stays readable at `GET /entries/{id}` (`?alg=ML-DSA-65` reads the other one) and still
verifies. The Receipt of a CNSA 2.0 checkpoint (ML-DSA-87, SHA-384 `kid`) is always ML-DSA-87 (-50) with no
opt-in, and is refused (501) when the witness has no ML-DSA-87 key; `POST /checkpoints` takes no
`Receipt-Alg`. An ML-DSA Receipt's protected `kid` (label 4) is the key's RFC 9679 COSE Key Thumbprint as raw
bytes (32 bytes with SHA-256 for -49; 48 with SHA-384 for -50), and the signature uses the empty ML-DSA
context (RFC 9964 Section 5). The key is served in `GET /.well-known/scitt-keys` (and by `kid` at
`/.well-known/scitt-keys/{kid}`) as an AKP COSE Key `{1: 7, 2: kid, 3: alg, -1: pub}`, and listed in
`GET /transparency/registration-policy` (`receipts.key.ml_dsa`), which also states these rules
(`receipts.ml_dsa`). To re-anchor an Ed25519-era record, register a Re-anchor Statement (AAC -07,
Cross-algorithm re-anchoring) as its JCS text on `POST /transparency/register-statement` with the opt-in:
the leaf entry is the SHA-256 of that text, as AAC's `reanchor.Verify` expects. Keys and rotation:
[`deploy/KEY-MANAGEMENT.md`](deploy/KEY-MANAGEMENT.md).

**Limits on `sub`.** A statement whose CWT `sub` is over 1024 bytes of UTF-8, or contains U+0000
(NUL), is refused (400) and nothing is written: the `sub` is indexed for
`GET /transparency/statements?subject=`. A statement registered before these limits still
returns its receipt when resubmitted. That route also refuses (400) a `subject` that contains
U+0000 (NUL).

**Dual-lookup window.** Resubmitting bytes that were registered before this migration
(under the legacy full-envelope scheme) still returns the original receipt: on a
new-scheme cache miss, the service falls back to a legacy-scheme lookup before deciding a
submission is genuinely new. No leaf is lost and no signature is invalidated by this
migration — only the identifier surface for new registrations changed shape.

### Checkpoint witness surface (`mmr-checkpoint`) on `/transparency/register-statement`

Not to be confused with `/checkpoints` above — this is a SEPARATE, older mechanism: a
checkpoint capsule — a signed snapshot of one log's MMR peak set, e.g. from
[`capsule-evidence`'s `checkpoint` module](https://github.com/action-state-group/capsule-evidence/blob/main/docs/checkpoint.md)
— wrapped as a Signed Statement, so it registers through the SAME
`/transparency/register-statement` endpoint above with zero new routes. What's different
is WITNESS behavior: a statement whose payload self-declares `"artifact_type":
"mmr-checkpoint"` is auto-recognized and checked against the log's own last-witnessed
checkpoint for its `log_id` before being co-signed. Any other `artifact_type` (or none)
registers exactly as an ordinary Signed Statement — `checkpoint_witness` stays `null`.
`/checkpoints` accepts the bare `CheckpointRecord` wire shape directly and verifies its
signature server-side, which this path does not. It is not stateless: it remembers, per
`log_id`, the last checkpoint it accepted, and advances that record only on a `first-seen`
or `continuity-witnessed` acceptance (never on a bare `registered` one) — see the
`/checkpoints` section above. Both surfaces read and write that same per-`log_id` record,
so a client uses one or the other for a given `log_id`, not both.

Payload shape (JSON, embedded as the COSE_Sign1's payload):

```json
{
  "artifact_type": "mmr-checkpoint",
  "log_id": "<caller-chosen log identifier>",
  "key_id": "<signer's key id -- doubles as a peer id>",
  "mmr_root": "<64-hex, 32-byte MMR root at mmr_size>",
  "mmr_size": 250,
  "prev_size": 100,
  "timestamp": "2026-08-22T00:00:00Z"
}
```

Checks performed, in order:

1. **Self-consistency** (400 on failure): `prev_size` strictly less than `mmr_size`,
   `mmr_root` is 64-hex, `log_id`/`key_id`/`timestamp` are non-empty strings, `log_id` of at most 1024 bytes of UTF-8,
   none of the three with U+0000 (NUL) (a statement registered before these limits still returns its receipt).
2. **Witness consistency** (409 on failure, response `detail` explains why): unknown
   `log_id` → accepted and graded `"first-seen"` — honestly, since there is nothing yet to
   be consistent with, no continuity is implied. A `log_id` this service already holds is
   refused and **never co-signed**: no log append, no signature, `tree_size` does not
   change. Its `key_id` is a label nothing verifies, so this path takes only a log's first
   checkpoint, and the refusal names no size or root; later checkpoints go to
   `POST /checkpoints`, signed by the log's own key.

### Reading a log's checkpoint back

`GET /checkpoints/{log_id}` (or `GET /checkpoints/{iss}?sub={sub}`) answers anyone with the log's `equivocations`: every position where two different roots were witnessed, so anyone can watch a log for forks. The last checkpoint's size, root, time and receipt would show how often the log is stamped, so they answer only a read signed with the log's own checkpoint key: the pinned key of an enrolled submitter, otherwise the key the log is bound to (below). The read sends two headers:

```
Checkpoint-Read-Time: <unix seconds, decimal, no leading zeros>
Checkpoint-Read-Signature: <the key's Ed25519 or ML-DSA signature, base64url without padding>
```

With `?sub=`, the log id is the `log_id` of the table above: `iss`, U+001F, `sub` for a log of its
own, but `iss` for `sub` = `iss` or `iss#<N>`, and the `sub` itself for `iss/logs/<N>`. A read
signs that string, which the answer also returns as `log_id`. A `log_id` or `sub` that contains
U+0000 (NUL) is refused (400).

A log with an ML-DSA key whose log id is not itself enrolled (a `/logs/<N>` or `?sub=` log of an
enrolled issuer included) also sends `Checkpoint-Key` with its public key,
because the witness holds only the key's thumbprint. An ML-DSA-87 read then carries about 10 KB of
headers, so a proxy in front of a witness has to allow header lines of over 6 KB.

The signature covers the UTF-8 bytes of `capsule-anchor/checkpoint-read/v1`, a line feed, the log id as the route receives it (decoded, so how `/` is percent-encoded does not matter), a line feed, and the time. The witness accepts a time within 300 seconds of its clock, so a captured header pair can be replayed for that long: send it only over HTTPS and never log it. A read with the headers that is not valid gets 403 with a `code` of `read_signature_malformed`, `read_time_skew` or `read_key_mismatch`, and nothing about the log. Every answer is `Cache-Control: no-store`. This is a small scheme of its own, not RFC 9421 HTTP Message Signatures. `packages/tests/vectors/checkpoint-read-vectors.json` holds test vectors.

**A log id belongs to its key.** Once the witness holds a checkpoint for an unenrolled log id, `POST /checkpoints` refuses a checkpoint for that log id signed by any other key (403, `code: log_key_mismatch`), before any continuity check, so the refusal names no size, root or time. An unenrolled log cannot change its key: a log with a new key starts a new log id, or enrolls. An enrolled log id follows its pinned key. The legacy `mmr-checkpoint` statement on `/transparency/register-statement` takes only a log's first checkpoint, and its refusal names no size or root either.

### Every route

From `packages/capsule_anchor/app.py`, `anchoring/router.py` and `anchoring/scrapi.py`, plus any
installed [extension](docs/extensions.md). FastAPI's
`/docs`, `/redoc` and `/openapi.json` are served too.

| Method | Path | Description |
|--------|------|-------------|
| `GET`  | `/` | Static landing page |
| `GET`  | `/health`, `/healthz`, `/livez` | Health: signing-key source, `key_id`, tree size, storage, entry retention, latest tree head, and the public-log state when that is on |
| `GET`  | `/.well-known/did.json` | Log public key as a DID document (JWK OKP), from `CAPSULE_ANCHOR_PUBLIC_HOST` |
| `POST` | `/checkpoints` | Register a CLL checkpoint (above) |
| `GET`  | `/checkpoints/{log_id}` | Any equivocations recorded for `log_id`, to anyone; the last checkpoint witnessed for it only to a read signed with the log's own key (see [Reading a log's checkpoint back](#reading-a-logs-checkpoint-back)). 404 if never seen, to any reader, so whether a log id was ever witnessed is public |
| `POST` | `/register` | Register a 64-hex digest (above) |
| `POST` | `/v1/digest` | Legacy alias of `/register` |
| `GET`  | `/v1/inclusion/{capsule_id}` | Inclusion proof and receipt for a registered digest (404 if absent); never registers |
| `POST` | `/transparency/register-statement` | Register a SCITT Signed Statement (above) |
| `GET`  | `/transparency/statements?subject=` | Every statement registered under a CWT `sub`, with what was kept of its payload and `payload_form` (unauthenticated claims; see [Data](#data-what-is-stored-and-what-leaves)) |
| `GET`  | `/transparency/registration-policy` | This service's registration policy (embedded-payload storage, size limits, issuer binding), privacy posture (what it stores, what leaves it), and how to check its receipts and signed tree heads (entry and leaf rule, receipt key) |
| `POST` | `/anchor/anchor` | Have the witness sign a caller's `{tenant_id, root_hash, seq_from, seq_to}` and append it to the log (the witness's own anchoring, not the extension module); adds an RFC 3161 timestamp when the TSA is on |
| `GET`  | `/anchor/countersigned-root` | Look up a signed root (a caller's root that this witness signed) by `tenant_id` and `root_hash` |
| `GET`  | `/anchor/sth` | Latest signed tree head of the RFC 6962 tree: JSON with an Ed25519 signature ([how to verify](docs/verify-sth.md)) |
| `GET`  | `/anchor/transparency-log?after_index=&limit=` | Append-only log feed, entries with `log_index >= after_index` in order, one page per response: `limit` defaults to and is capped at 1000 (0 or less is 400). While more entries remain, a `Link: <?after_index=K&limit=L>; rel="next"` header names the next page; follow it until it is absent, then poll again from the last `log_index + 1`. `capsule_id=` limits the feed to one capsule's entries, paged the same way |
| `GET`  | `/anchor/inclusion-proof-ct` | RFC 6962 CT inclusion proof |
| `GET`  | `/anchor/consistency-proof` | RFC 6962 consistency proof |
| `POST` | `/anchor/inclusion-proof` | A Merkle proof over leaf hashes the caller supplies |
| `POST` | `/anchor/verify-inclusion` | Check a Merkle proof; returns `{valid}` |
| `GET`  | `/anchor/log-pubkey` | The log's Ed25519 public key (`pubkey_hex` + `key_id`) |
| `GET`  | `/anchor/authority-pubkey` | Permanent alias of `/anchor/log-pubkey`, same body, for existing callers |
| `GET`  | `/anchor/public-log/latest` | The latest external public-log receipt (404 when that rail is off or nothing is published yet) |
| `GET`  | `/anchor/public-log/entries?since=` | External public-log receipts after a tree size (`[]` when the rail is off) |
| `POST` | `/entries` | SCRAPI registration for a History anchor (`application/cose`): the body is a COSE_Sign1 CLL checkpoint statement exactly as signed. The entry is SHA-256 of those bytes (legacy rule), so the Receipt's leaf is the checkpoint's anchor (interop profile v1 6.2.2) and `capsulectl verify --history` can report `anchor_witnessed`. 201 with the Receipt and a `Location` of `/entries/{id}`; the same bytes return the same Receipt while it is held (entry retention and a withdrawn signing key apply as for `GET /entries/{id}`); a CNSA 2.0 checkpoint's Receipt is ML-DSA-87 (501 without that key). Checkpoint-only and signature-verified as `POST /checkpoints` is (an enrolled log's pinned key, else the key the statement names): 400 for anything else or a bad `Checkpoint-Key` header, 401 for a signature that does not verify, 409 if a non-public row holds the hash, 413 over the size cap, 429 over the rate limits. Moves no checkpoint state. Problem details as above |
| `GET`  | `/entries/{id}` | SCRAPI receipt resolution: the COSE Receipt for an `entry_hash` a plain registration returned (`application/cose`); never a checkpoint receipt. 400 for an id that is not 64 hex, 404 if none. Errors are concise problem details (RFC 9290) |
| `GET`  | `/.well-known/scitt-keys` | SCRAPI key discovery: the COSE Key Set (`application/cbor`) of the key signing now and any retired key listed in `CAPSULE_ANCHOR_RETIRED_KEYS_FILE` (a retired key marked `"withdrawn": true` stays listed, and the key set does not mark it; see `deploy/KEY-MANAGEMENT.md`) |
| `GET`  | `/.well-known/scitt-keys/{kid}` | One COSE Key by the `kid` a Receipt carries, as its text or unpadded base64url; 404 if unknown |

---

## Data: what is stored and what leaves

**Stored** (SQLite or Postgres; `anchoring/store.py`): the log's leaf hashes;
signed roots (`countersigned_roots`) with their caller-chosen `tenant_id`; the capsule ids bound
to log entries; the receipt cache; per-`log_id` checkpoint state and recorded
equivocations; the tree heads; public-log receipts and failures; and a subject
index for Signed Statements.

**A Signed Statement's embedded payload is stored detached by default.**
`/transparency/register-statement` accepts any COSE_Sign1 up to 64 KB, within the
length limits above, and does not verify its signature (a CLL checkpoint or a bare Producer Envelope is checked
under `CAPSULE_ANCHOR_REGISTER_CHECKS`, see OPERATOR_GUIDE.md). When the statement's protected header carries a CWT
`sub`, the service indexes it under that subject and keeps, of its payload
(`anchoring/payload_policy.py`):

| The statement | Kept in the subject index | `payload_form` |
|---|---|---|
| made over a hash: the [RFC 9943](https://www.rfc-editor.org/rfc/rfc9943) §6.2 hash envelope (protected header 258 `payload_hash_alg`, payload of that digest's length), or a 32-byte `capsule_id` under `application/vnd.agent-action-capsule.capsule-id+octet-stream` | the payload as submitted (it is a digest) | `digest` |
| any other embedded payload (the default) | only the payload's SHA-256 (§8.4) | `sha256` |
| any other embedded payload, when the operator opts in and it is within the cap | the payload as submitted | `embedded` |

`GET /transparency/statements` returns that value with its `payload_form`.
**Submit a statement made over a hash** (§6.2): put the digest in the payload
and keep the preimage yourself.

**Receipts are unaffected.** A receipt covers the entry hash, the SHA-256 of
the statement's `Sig_structure`, which includes the payload and is computed at
registration, so it verifies offline with any SCITT verifier exactly as before.
What a detached payload changes is who can re-check the statement's signature
later: anyone holding the statement from its issuer can; this service no longer
holds the payload to (§5.1.3). A relying party gets the statement, payload
included, from its issuer.

**The registration policy is the operator's and is published** (§5.1.1):
`CAPSULE_ANCHOR_STORE_EMBEDDED_PAYLOADS` (`off` by default, or `on`) and
`CAPSULE_ANCHOR_EMBEDDED_PAYLOAD_MAX_BYTES` (the cap for `on`, default 1024;
a larger payload is stored detached). A malformed value stops startup.
`GET /transparency/registration-policy` publishes this policy and the service's
privacy posture (what it stores, what leaves it) so an issuer can decide what
to submit: RFC 9943 §8.2 puts that check on issuers. `/health` carries
`embedded_payloads` (`detached` or `as_submitted_up_to_cap`).

**How to check a receipt is published there too** (capsule-anchor#124), so a
verifier of a receipt signed by a published key needs no other document from this
service: `receipts` gives the entry rule for each
`entry_hash_scheme` (`sig_structure`: SHA-256 of the statement's RFC 9052
`Sig_structure`; `legacy`: SHA-256 of the registered bytes), the RFC 9162 leaf
`SHA-256(0x00 || entry)`, where the inclusion proof sits (unprotected label 396,
not signed), that the signature covers the Merkle root alone, and the receipt key
(`key_id`, `/anchor/log-pubkey`, `/.well-known/did.json`, key selection and
rotation). `signed_tree_heads` gives the tree-head signing input, which writes the
timestamp ending in `+00:00` where `GET /anchor/sth` shows `Z` in `timestamp` (`signed_timestamp`
carries the signed string), and how to bind a
receipt's root at its `tree_size` to a verified tree head with
`GET /anchor/consistency-proof`.

Why receipts verify the same either way, and how that was checked:
[`docs/architecture/19-embedded-payload-storage.md`](docs/architecture/19-embedded-payload-storage.md).

**Statements registered before this policy** keep what was stored then (their
payload as submitted; `payload_form` is `null`). The policy applies to new
registrations only; nothing is rewritten.

The subject and a signed root's `tenant_id` are stored verbatim.

**What leaves the service**, each only when the operator turns it on:

- **External public log** (`CAPSULE_ANCHOR_PUBLIC_LOG=rekor`): the service's own
  Signed Tree Heads, as below.
- **RFC 3161 timestamps** (`CAPSULE_ANCHOR_TSA_ENABLED=1`): the SHA-256 of a
  signed root, sent to the TSA from `/anchor/anchor` only.
- **Whatever an installed extension adds**, listed under `privacy.leaves` of
  `GET /transparency/registration-policy` as `extension <name>: ...`.

Nothing else is sent anywhere; there is no telemetry.

## Publishing tree heads to an external public log (optional)

`packages/capsule_anchor/public_log/` publishes this service's own Signed Tree
Heads to an external transparency log, so that anyone can see which tree heads
it issued. It is **off unless `CAPSULE_ANCHOR_PUBLIC_LOG=rekor`** (the only other
accepted value is `none`, the default; anything else stops startup), and with
it on an ephemeral signing key is refused.

- **What is published:** only the current tree head, as canonical JSON of
  `{tree_size, root_hash, timestamp}`, in a DSSE envelope signed by the
  service's log signing key, to `CAPSULE_ANCHOR_REKOR_URL` (default
  `https://rekor.sigstore.dev`). No record, digest or checkpoint is published.
- **When:** a background thread wakes every `CAPSULE_ANCHOR_PUBLIC_LOG_INTERVAL`
  seconds (default 300) and calls `publish_if_new`: nothing when the log is
  empty or the current tree head is already published; otherwise it submits it
  and stores the external receipt. Once more at shutdown. Never inline on a
  registration request.
- **Failures** are logged, counted and stored; after 12 in a row `/health`
  reports `public_log: "degraded"` (without changing `ok`).
- **Reading back:** `GET /anchor/public-log/latest` and
  `GET /anchor/public-log/entries`. When a published receipt already covers a
  `/checkpoints` response's tree size, the response names it (`public_log`),
  and a copy of the receipt carries it in an unprotected header; the stored
  receipt and its signature are unchanged.

## Extensions (provisional)

An installed package can add routes at startup through the `capsule_anchor.extensions`
entry-point group. No extension is bundled; any installed package that registers that entry point is loaded at startup. Anything an extension signs through the
context is signed with this witness's key, so install one knowingly. The contract is
provisional (v0) and may change before a release; see [`docs/extensions.md`](docs/extensions.md).
The countersign module that used to ship here now lives outside this repository.

## Other modules

- `cross_witness_conformance/`: checks an external CLL checkpoint submitter
  (`trace-registry/v1` by default) against this witness: wire form and enrolled
  identity and grade, the tie-back through `/v1/inclusion/{capsule_id}` with
  offline receipt verification, and chain continuity.
  `python -m capsule_anchor.cross_witness_conformance.watcher <checkpoint-file|-> [--witness-base-url URL]`.
- `anchoring/retention.py`: optional pruning of the receipt cache only
  (`CAPSULE_ANCHOR_ENTRY_RETENTION`, seconds; unset means never). Log entries,
  tree heads and recorded equivocations are never pruned.
- `attestation/`: the single Ed25519 signing root (tree heads, COSE receipts,
  signed roots, countersignatures). It has no HTTP route: a public
  sign-these-bytes endpoint would let anyone mint this service's signature.
- `contracts/`: the shared data models (`types.py`) and protocols
  (`protocols.py`), and a pure-Python crypto shim (`crypto_shim.py`).
- `examples/cross-witness-checkpoint-smoke/`: build a COSE checkpoint, submit it
  to `/checkpoints`, fetch it back through `/v1/inclusion/{digest}` and verify it
  offline; with a walkthrough and a recorded transcript.

---

## Self-host

Anyone can run one. The DID published at `/.well-known/did.json` is derived from
`CAPSULE_ANCHOR_PUBLIC_HOST` — when you host it, the DID is yours, not ours; there is no default
to our domain, so you must set it to the hostname you actually serve from.

### pip

The three steps in [Quick start](#quick-start) install it with pip and run it
locally. For a real deployment, install the Postgres store with
`pip install 'capsule-anchor[postgres]'` (it needs psycopg), set `CAPSULE_ANCHOR_PUBLIC_HOST` to the hostname you
actually serve from and `CAPSULE_ANCHOR_DATABASE_URL` to a Postgres connection
URL; without one the service refuses to start. See
[`deploy/DEPLOY.md`](deploy/DEPLOY.md).

### Docker

```bash
docker build -t capsule-anchor .
docker run -p 8000:8000 \
  -e CAPSULE_ANCHOR_SIGNING_KEY=<your-hex-seed> \
  -e CAPSULE_ANCHOR_PUBLIC_HOST=your-domain.example.com \
  capsule-anchor
```

### Cloud Run (one command)

```bash
gcloud run deploy capsule-anchor \
  --source . \
  --project=YOUR_PROJECT \
  --region=us-central1 \
  --port=8000 \
  --max-instances=1 \
  --allow-unauthenticated \
  --set-env-vars=CAPSULE_ANCHOR_PUBLIC_HOST=your-domain.example.com \
  --set-secrets=CAPSULE_ANCHOR_SIGNING_KEY=your-signing-key-secret:latest
```

The public instance at `witness.agentactioncapsule.org` is deployed this way on
GCP. See [`deploy/DEPLOY.md`](deploy/DEPLOY.md) for the full walkthrough.

---

## Configuration

The service is **fail-closed by default**: it refuses to start without both a stable signing key
and a durable store. The `INSECURE_*` env vars below are dev-only escape hatches.

| Env var | Default | Purpose |
|---------|---------|---------|
| `CAPSULE_ANCHOR_SIGNING_KEY` | _(required)_ | Hex-encoded Ed25519 seed (from Secret Manager). Absent → startup fails. |
| `CAPSULE_ANCHOR_SIGNING_KEY_FILE` | — | Alternative: path to a PEM/seed file. |
| `CAPSULE_ANCHOR_DATABASE_URL` | _(required)_ | Postgres connection URL. Absent → startup fails. |
| `CAPSULE_ANCHOR_HOST` | `0.0.0.0` | Bind host. |
| `CAPSULE_ANCHOR_PORT` | `8000` | Bind port. |
| `CAPSULE_ANCHOR_PUBLIC_HOST` | _(required)_ | The hostname you serve from; the DID derives from it. |
| `CAPSULE_ANCHOR_OPERATOR` | — | Optional `operator` field in `/.well-known/did.json`. |
| `CAPSULE_ANCHOR_REQUIRE_CONSISTENCY_PROOF` | `enforce` | `off`, `warn` or `enforce`, for native CLL checkpoints (above). |
| `CAPSULE_ANCHOR_CHECKPOINT_SUBMITTERS_FILE` | packaged `config/checkpoint_submitters.json` | The enrolled-submitter allowlist. |
| `CAPSULE_ANCHOR_STH_REFRESH_INTERVAL` | `60` | Seconds between tree-head refreshes. |
| `CAPSULE_ANCHOR_ENTRY_RETENTION` | unlimited | Prune the receipt cache after this many seconds. |
| `CAPSULE_ANCHOR_ENTRY_RETENTION_SWEEP_INTERVAL` | `3600` | Seconds between retention sweeps. |
| `CAPSULE_ANCHOR_TSA_ENABLED` | `0` | Set `1` to add RFC 3161 TSA timestamps to anchors. |
| `CAPSULE_ANCHOR_TSA_URL` | FreeTSA | Override the TSA endpoint. |
| `CAPSULE_ANCHOR_PUBLIC_LOG` | `none` | `rekor` publishes this service's tree heads (see above). |
| `CAPSULE_ANCHOR_REKOR_URL` | `https://rekor.sigstore.dev` | Where they go. |
| `CAPSULE_ANCHOR_PUBLIC_LOG_INTERVAL` | `300` | Seconds between publish attempts. |
| `CAPSULE_ANCHOR_PUBLIC_LOG_TIMEOUT` | `10` | HTTP timeout, seconds. |
| `CAPSULE_ANCHOR_RETIRED_KEYS_FILE` | — | JSON list of `{"kid", "public_key_hex"}` for keys that signed Receipts before a rotation; served by the SCRAPI key resources. An entry may add `"withdrawn": true`: `GET /entries/{id}` then re-signs a Receipt that key signed with the current key at the same leaf. |
| `CAPSULE_ANCHOR_STORE_EMBEDDED_PAYLOADS` | `off` | `on` keeps a Signed Statement's embedded payload as submitted, up to the cap; `off` stores it detached (its SHA-256). |
| `CAPSULE_ANCHOR_EMBEDDED_PAYLOAD_MAX_BYTES` | `1024` | The cap for `on`; a larger payload is stored detached. |
| `AAC_ANCHOR_URL` | — | Consumed by `capsule-evidence` to point at this instance; used only with `CAPSULE_ANCHOR=legacy-on` or `anchor=True`. |
| `CAPSULE_ANCHOR_INSECURE_EPHEMERAL_KEY` | — | **Dev only.** Set `1` to allow startup without a signing key. |
| `CAPSULE_ANCHOR_INSECURE_IN_MEMORY` | — | **Dev only.** Set `1` to allow startup without `CAPSULE_ANCHOR_DATABASE_URL`. |

**Storage:** Postgres (`[postgres]` extra + `CAPSULE_ANCHOR_DATABASE_URL`) is required in production.
For Cloud Run, use the unix-socket URL form with `--add-cloudsql-instances`. See [`deploy/DEPLOY.md`](deploy/DEPLOY.md).

---

<a id="pairing-with-capsule-emit"></a>

## Pairing with capsule-evidence

`capsule-anchor` is the server-side counterpart to
[`capsule-evidence`](https://github.com/action-state-group/capsule-evidence) (formerly `capsule-emit`), the
producer library for the
[Agent Action Capsule](https://github.com/action-state-group/agent-action-capsule)
profile.

```
capsule-evidence
  → POST /checkpoints
    (or the opt-in POST /register)
  → capsule-anchor → COSE Receipt
  → RFC 9162 CT log (append-only)
  → agent-action-capsule verify
    (offline)
```

The `AAC_ANCHOR_URL` environment variable or `anchor_url=` parameter in
`capsule-evidence`, with `CAPSULE_ANCHOR=legacy-on` or `anchor=True`, lets you repoint at any `capsule-anchor` instance — the
public one, a private self-hosted deployment, or a local instance for
development. This is the per-capsule `anchor=`/`/register` path — since 0.5.0
(released as `capsule-emit`, its former name), `capsule-evidence`'s witnessing path is the per-stream CLL checkpoint
(`CAPSULE_WITNESS_URL`, which has no default: name the witness you use);
see [Witness host: checkpoints vs. registration](#witness-host-checkpoints-vs-registration).

**See [ADOPT.md](ADOPT.md) for the full adoption ladder** — no anchor, self-hosted,
public, and the roadmap toward issuer-binding-enforced registration — stated as
what works today vs. what's still designed, not yet built.

---

## Third-party usage

Independent parties have registered statements and verified receipts against the
live public instance. The Microsoft-signed statement at leaf 151 and the
[examples-repo PR #4](https://github.com/action-state-group/agent-action-capsule/pull/4)
are on the public record; receipts from that run were verified by an independent
verifier written on a different COSE stack, confirming the log and receipt format
interoperate across implementations.

---

## Provenance, neutrality & governance

`capsule-anchor` is developed by **Action State Group, Inc.** and published as
open-source software (Apache-2.0). It is product-free — no commercial features,
tier gates, or telemetry are present.

The service implements:

- [RFC 9943](https://www.rfc-editor.org/rfc/rfc9943) — SCITT Architecture (Transparency Service)
- [RFC 9162 / RFC 6962](https://www.rfc-editor.org/rfc/rfc9162) — Certificate Transparency log
- [RFC 9942](https://www.rfc-editor.org/rfc/rfc9942) — COSE Receipt format
- [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032) / [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052) — Ed25519 / COSE_Sign1

It is designed with a clean transfer path to a neutral standards body or
foundation donation when the ecosystem matures.

---

## License

Apache 2.0 — see [LICENSE](LICENSE). Contributions follow
[CONTRIBUTING.md](CONTRIBUTING.md) and the
[Developer Certificate of Origin](CONTRIBUTING.md#developer-certificate-of-origin-dco)
(sign off with `git commit -s`; no CLA). How the project is run is in
[GOVERNANCE.md](GOVERNANCE.md); the maintainers are listed in
[MAINTAINERS.md](MAINTAINERS.md), and security reports go through
[SECURITY.md](SECURITY.md).
