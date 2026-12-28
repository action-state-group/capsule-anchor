# Deploying capsule-witness (Cloud Run) — built from the capsule-anchor repo

## Runtime configuration

| Variable | Source in prod | Purpose |
|---|---|---|
| `CAPSULE_ANCHOR_SIGNING_KEY` | Secret Manager | Hex-encoded Ed25519 seed. **Required** — startup fails without it (see [Key Management](KEY-MANAGEMENT.md)). |
| `CAPSULE_ANCHOR_SIGNING_KEY_FILE` | Mounted secret file | Alt: path to PEM/seed file. |
| `CAPSULE_ANCHOR_DATABASE_URL` | Secret Manager | Postgres connection URL. **Required** — startup fails without it. |
| `CAPSULE_ANCHOR_PUBLIC_HOST` | env | Hostname this instance is served from (e.g. `witness.agentactioncapsule.org`). **Required** — startup fails without it. Becomes the `did:web:<host>` identity at `/.well-known/did.json`; never defaults to our domain. |
| `CAPSULE_ANCHOR_OPERATOR` | env | Optional self-declared operator string, published as `did.json`'s `operator` field. Absent unless set — never our brand by default. |
| `CAPSULE_ANCHOR_HOST` / `CAPSULE_ANCHOR_PORT` | env | Bind address (default `0.0.0.0:8000`). |
| `CAPSULE_ANCHOR_TSA_ENABLED` | env | Set to `1` to enable RFC 3161 TSA timestamps (opt-in). |
| `CAPSULE_ANCHOR_TSA_URL` | env | Override TSA endpoint (default: FreeTSA). |
| `CAPSULE_ANCHOR_REQUIRE_CONSISTENCY_PROOF` | env | `off`, `warn` or `enforce` (default): what `POST /checkpoints` does with a native CLL checkpoint that carries no `consistency_proof` after its log's first. The hosted witness is set to `enforce`. `gcloud run deploy --source .` keeps it; a deploy that passes `--set-env-vars` replaces every variable and must name it again. To return to `warn` without changing the code: `gcloud run services update capsule-witness --project=PROJECT_ID --region=us-central1 --update-env-vars CAPSULE_ANCHOR_REQUIRE_CONSISTENCY_PROOF=warn`. |
| `CAPSULE_ANCHOR_PUBLIC_LOG` | env | `rekor` or `none` (default `none`). Publishes this instance's own STHs to Sigstore Rekor on a schedule — see `docs/architecture/18-public-log-anchor.md`. Refuses to start with `rekor` if the signing key is ephemeral. |
| `CAPSULE_ANCHOR_REKOR_URL` | env | Rekor instance base URL (default `https://rekor.sigstore.dev`). |
| `CAPSULE_ANCHOR_PUBLIC_LOG_INTERVAL` | env | Seconds between scheduled publish attempts (default `300`). |
| `CAPSULE_ANCHOR_PUBLIC_LOG_TIMEOUT` | env | HTTP timeout in seconds for the public-log backend (default `10`). |
| `CAPSULE_ANCHOR_INSECURE_EPHEMERAL_KEY` | env | **Dev only.** Set `1` to allow startup without a configured signing key. Never set in production. |
| `CAPSULE_ANCHOR_INSECURE_IN_MEMORY` | env | **Dev only.** Set `1` to allow startup without `CAPSULE_ANCHOR_DATABASE_URL`. Never set in production. |

**Fail-closed defaults:** the service refuses to start without both `CAPSULE_ANCHOR_SIGNING_KEY` and
`CAPSULE_ANCHOR_DATABASE_URL`. Silent in-memory storage would lose the CT log on restart (prior receipts
become unverifiable); an ephemeral signing key would change the authority identity on every restart.

### Public-log rail (optional, off by default)

Set `CAPSULE_ANCHOR_PUBLIC_LOG=rekor` to publish this instance's own STHs to Sigstore
Rekor on a schedule — see `docs/architecture/18-public-log-anchor.md`. Turn it on in
staging first, let it run 24 hours (checking for duplicate publishes or rate-limit
responses), then enable in production and publish the first entry's `uuid` on the
Trust page. Smoke check after enabling:

```bash
curl -s https://witness.agentactioncapsule.org/anchor/public-log/latest | python3 -m json.tool
# 404 with `{"detail": "no public-log entry published yet"}` is expected until the
# first CAPSULE_ANCHOR_PUBLIC_LOG_INTERVAL tick elapses; a populated body confirms
# the rail is live.
curl -s https://witness.agentactioncapsule.org/health | python3 -m json.tool
# "public_log": "ok" once at least one publish has succeeded.
```

## Cloud SQL setup

```bash
# 1. Create the Cloud SQL Postgres instance (if not already provisioned)
gcloud sql instances create capsule-anchor-pg \
  --database-version=POSTGRES_15 \
  --tier=db-f1-micro \
  --region=us-central1 \
  --project=PROJECT_ID

# 2. Create the database
gcloud sql databases create capsule_anchor \
  --instance=capsule-anchor-pg \
  --project=PROJECT_ID

# 3. Create a DB user
gcloud sql users create anchor \
  --instance=capsule-anchor-pg \
  --password=STRONG_PASSWORD \
  --project=PROJECT_ID

# 4. Store the connection URL in Secret Manager
# Cloud Run unix-socket form (no TCP, no VPC connector needed):
echo -n "postgresql://anchor:STRONG_PASSWORD@/capsule_anchor?host=/cloudsql/PROJECT_ID:us-central1:capsule-anchor-pg" | \
  gcloud secrets create capsule-anchor-database-url --data-file=- --project=PROJECT_ID
```

## Quick deploy (production — Postgres-backed, stable key)

```bash
# 1. Generate and store the signing key
python3 -c "import os; print(os.urandom(32).hex())" | \
  gcloud secrets create capsule-anchor-signing-key --data-file=- --project=PROJECT_ID

# 1b. The two ML-DSA Receipt keys (see "ML-DSA Receipt keys" below). Create them before the first deploy:
#     the deploy lists them, and Cloud Run refuses a secret that does not exist.
python3 -c "import os; print(os.urandom(32).hex())" | \
  gcloud secrets create capsule-anchor-receipt-mldsa65-key --data-file=- --project=PROJECT_ID
python3 -c "import os; print(os.urandom(32).hex())" | \
  gcloud secrets create capsule-anchor-receipt-mldsa87-key --data-file=- --project=PROJECT_ID
# The Cloud Run runtime service account reads every secret above (roles/secretmanager.secretAccessor on each).
# Grant it to that account only; the Cloud Build account just passes the secret names.

# 2. Deploy with Cloud SQL + secrets
gcloud run deploy capsule-witness \
  --source . \
  --update-labels=git-sha=$(s=$(git status --porcelain --untracked-files=all) && test -z "$s" && git rev-parse --short=12 HEAD) \
  --project=PROJECT_ID \
  --region=us-central1 \
  --port=8000 \
  --allow-unauthenticated \
  --add-cloudsql-instances=PROJECT_ID:us-central1:capsule-anchor-pg \
  --update-env-vars=CAPSULE_ANCHOR_PUBLIC_HOST=witness.agentactioncapsule.org,CAPSULE_ANCHOR_REQUIRE_CONSISTENCY_PROOF=enforce,CAPSULE_ANCHOR_PUBLIC_LOG=rekor \
  --update-secrets=\
CAPSULE_ANCHOR_SIGNING_KEY=capsule-anchor-signing-key:latest,\
CAPSULE_ANCHOR_DATABASE_URL=capsule-anchor-database-url:latest,\
CAPSULE_ANCHOR_RECEIPT_MLDSA65_KEY=capsule-anchor-receipt-mldsa65-key:latest,\
CAPSULE_ANCHOR_RECEIPT_MLDSA87_KEY=capsule-anchor-receipt-mldsa87-key:latest
```

**`CAPSULE_ANCHOR_PUBLIC_HOST` is now required** — the service fails
closed at startup without it (no default to our domain). Any revision deployed after this change
lands MUST set it, or the service will crash-loop.

No `--max-instances` cap is needed when using Postgres: all instances share the same append-only log,
the singleton STH row is written through an atomic compare-and-swap (safe against N concurrent
refresh timers — see HA notes below), and the rate limiter is per-instance. Remove
`--max-instances=1` from any prior deploy commands — it was only safe with in-memory storage.

## ML-DSA Receipt keys (capsule-anchor#201)

Adds the post-quantum Receipt keys to a deployment that already runs the Ed25519 key. It changes nothing for
a Receipt that does not ask for ML-DSA. The deploy itself is a separate, recorded step. `capsule-witness` is the
service name used above. A new deployment does not need this section: Quick deploy above creates both secrets
before its first deploy. Order matters:

1. **Create the two secrets, and give the Cloud Run runtime service account `secretAccessor` on them, before
   any deploy that lists them** (steps 1 and 2 below). Cloud Run refuses a deploy that names a missing secret.
2. **Then deploy the revision that carries this change**, through `deploy/cloudbuild.yaml` or the Quick deploy
   command above: both list the signing key, the database URL and the two ML-DSA secrets with `--update-secrets`,
   which also leaves other mounts (the retired-keys file) in place. A plain `--set-secrets` replaces the whole
   list, so any hand-written deploy command must name all four or that revision silently drops the ML-DSA keys
   (and with them the ML-DSA Receipts and CNSA 2.0 checkpoints, which then answer 501). The keys are optional in
   the application: without them the witness issues Ed25519 Receipts exactly as before, and a Receipt that needs
   a missing key is refused (501): a CNSA 2.0 checkpoint without the ML-DSA-87 key, a registration that sends
   `Receipt-Alg: ML-DSA-65` without the ML-DSA-65 key.

```bash
# 0. Record the revision to roll back to (see Rollback below).
gcloud run services describe capsule-witness --project=PROJECT_ID --region=us-central1 \
  --format='value(status.latestReadyRevisionName)'

# 1. Generate and store one seed per key (skip this if Quick deploy already created them). ML-DSA-65 for the opt-in; ML-DSA-87 for CNSA 2.0 checkpoints.
python3 -c "import os; print(os.urandom(32).hex())" | \
  gcloud secrets create capsule-anchor-receipt-mldsa65-key --data-file=- --project=PROJECT_ID
python3 -c "import os; print(os.urandom(32).hex())" | \
  gcloud secrets create capsule-anchor-receipt-mldsa87-key --data-file=- --project=PROJECT_ID

# 2. Let the Cloud Run runtime service account read them (it already reads the signing key and the database URL).
gcloud secrets add-iam-policy-binding capsule-anchor-receipt-mldsa65-key --project=PROJECT_ID \
  --member=serviceAccount:RUNTIME_SERVICE_ACCOUNT --role=roles/secretmanager.secretAccessor
gcloud secrets add-iam-policy-binding capsule-anchor-receipt-mldsa87-key --project=PROJECT_ID \
  --member=serviceAccount:RUNTIME_SERVICE_ACCOUNT --role=roles/secretmanager.secretAccessor

# 3. Add them to the running service without rebuilding the image; --update-secrets keeps the ones it has. This
#    still creates a new revision: take it through the recorded deploy step and the Rollback below.
gcloud run services update capsule-witness --project=PROJECT_ID --region=us-central1 \
  --update-secrets=CAPSULE_ANCHOR_RECEIPT_MLDSA65_KEY=capsule-anchor-receipt-mldsa65-key:latest,\
CAPSULE_ANCHOR_RECEIPT_MLDSA87_KEY=capsule-anchor-receipt-mldsa87-key:latest
```

Check once the revision is ready (replace the host). Registering anything on the live witness is permanent (an
append-only log): use two fresh synthetic digests.

```bash
H=https://witness.agentactioncapsule.org
# Both keys listed, with the thumbprints Receipts will carry; the Ed25519 key is unchanged.
curl -s $H/transparency/registration-policy | python3 -c "import json,sys; print(json.load(sys.stdin)['receipts']['key']['ml_dsa'])"
curl -s $H/.well-known/scitt-keys | python3 -c "import sys,cbor2; print([(k[1], k.get(3)) for k in cbor2.loads(sys.stdin.buffer.read())])"
# The Receipt's alg: -19 by default, -49 on the opt-in. Each line must print what the comment says.
alg() { python3 -c "import sys,json,base64,cbor2; r=base64.b64decode(json.load(sys.stdin)['receipt_b64']); print(cbor2.loads(cbor2.loads(r).value[0])[1])"; }
curl -s -X POST $H/register -H 'content-type: application/json' -d '{"capsule_id":"<64 hex>"}' | alg                              # -19
curl -s -X POST $H/register -H 'content-type: application/json' -H 'Receipt-Alg: ML-DSA-65' -d '{"capsule_id":"<another 64 hex>"}' | alg   # -49
```

If a check fails, send traffic back to the recorded revision (Rollback below). Removing only the two secrets
returns the service to Ed25519-only Receipts; the ML-DSA Receipts already issued stay in the log and verify
against the published keys, so keep the secrets stored and list the keys in the retired-keys file
([KEY-MANAGEMENT.md](KEY-MANAGEMENT.md#rotating-or-withdrawing-an-ml-dsa-receipt-key)) when a key is replaced.

## One service, two domains: witness.aac (primary) + anchor.aac (legacy alias)

**Finalized 2026-08-28 (Steven): ONE Cloud Run service, TWO domain mappings, and "witness"
is the service vocabulary.** This repo's code deploys as the Cloud Run service
**`capsule-witness`** — it runs the full Transparency Service (`WITNESS_ONLY` was removed in
#30). Both hostnames point at that one service:

- **`witness.agentactioncapsule.org`** — primary. The CLL/checkpoint surface: `POST /checkpoints`
  (default; COSE checkpoint wire; verify-before-signing; a non-checkpoint body gets one named
  400) + `POST /register` (opt-in per-record receipt) + `/health`.
- **`anchor.agentactioncapsule.org`** — legacy alias of the *same* service, still answering its
  legacy routes (`/v1/digest`, `/transparency/register-statement`, `/anchor/*`) for existing
  callers. "anchor" survives only as this deprecated alias and never appears as service vocabulary
  in new docs; its eventual removal is a later decision.

Note the naming split: the **repo/codebase** is still `capsule-anchor` and the secret/instance
names (`capsule-anchor-signing-key`, `capsule-anchor-pg`, `CAPSULE_ANCHOR_*`) are unchanged — they
are codebase/infra identifiers, not the service name. Only the Cloud Run **service** is
`capsule-witness`.

**A production deploy needs Ethan's go-ahead first; nothing below goes live without it.**

```bash
# Deploy the service from this repo checkout (current main):
gcloud run deploy capsule-witness \
  --source . --project=PROJECT_ID --region=us-central1 --port=8000 --allow-unauthenticated \
  --update-labels=git-sha=$(s=$(git status --porcelain --untracked-files=all) && test -z "$s" && git rev-parse --short=12 HEAD) \
  --add-cloudsql-instances=PROJECT_ID:us-central1:capsule-anchor-pg \
  --update-env-vars=CAPSULE_ANCHOR_PUBLIC_HOST=witness.agentactioncapsule.org,CAPSULE_ANCHOR_REQUIRE_CONSISTENCY_PROOF=enforce,CAPSULE_ANCHOR_PUBLIC_LOG=rekor \
  --update-secrets=CAPSULE_ANCHOR_SIGNING_KEY=capsule-anchor-signing-key:latest,CAPSULE_ANCHOR_DATABASE_URL=capsule-anchor-database-url:latest,CAPSULE_ANCHOR_RECEIPT_MLDSA65_KEY=capsule-anchor-receipt-mldsa65-key:latest,CAPSULE_ANCHOR_RECEIPT_MLDSA87_KEY=capsule-anchor-receipt-mldsa87-key:latest

# Map BOTH hostnames onto the one capsule-witness service:
gcloud beta run domain-mappings create --service=capsule-witness \
  --domain=witness.agentactioncapsule.org --region=us-central1 --project=PROJECT_ID
gcloud beta run domain-mappings create --service=capsule-witness \
  --domain=anchor.agentactioncapsule.org --region=us-central1 --project=PROJECT_ID
```

Each `domain-mappings create` prints the DNS record to add — normally a single
`CNAME  <name>  ghs.googlehosted.com.`. TLS provisions automatically once DNS resolves (minutes
to ~an hour); a remap of an existing hostname triggers a fresh managed-cert provision, so expect a
short propagation window. Both hostnames answer with the same `key_id`.

Verify both domains serve from the one service:

```bash
curl -s https://witness.agentactioncapsule.org/health | python3 -m json.tool
curl -s https://anchor.agentactioncapsule.org/health   | python3 -m json.tool   # same key_id

curl -s -o /dev/null -w '%{http_code}
' -X POST https://witness.agentactioncapsule.org/checkpoints \
  -H 'content-type: application/cll-checkpoint+cbor' --data-binary 'nope'        # 400 (named refusal)
curl -s -o /dev/null -w '%{http_code}
' -X POST https://witness.agentactioncapsule.org/register \
  -H 'content-type: application/json' -d '{"capsule_id":"'"$(printf 'e%.0s' $(seq 64))"'"}'  # 2xx
curl -s -o /dev/null -w '%{http_code}
' -X POST https://anchor.agentactioncapsule.org/v1/digest -d '{}'  # 422 (legacy route live)
```

**A third hostname, `ts.agentactioncapsule.org` ("ts" = Transparency Service), must also be
remapped — it is NOT optional.** It is the hardcoded default in the shipped `agent-action-capsule`
library (`anchor.py`: `_DEFAULT_TS_URL = "https://ts.agentactioncapsule.org"`), so deleting the old
service while `ts.aac` still points at it breaks every existing install's default anchor path. Remap
it like the others, then retire the old service only after all THREE hostnames are green on
`capsule-witness`:

```bash
# remap the Transparency-Service alias (library default) onto capsule-witness:
gcloud beta run domain-mappings delete --domain=ts.agentactioncapsule.org --region=us-central1 --project=PROJECT_ID
gcloud beta run domain-mappings create --service=capsule-witness --domain=ts.agentactioncapsule.org --region=us-central1 --project=PROJECT_ID
curl -s https://ts.agentactioncapsule.org/health   # 200, same key_id

# confirm NOTHING still targets capsule-anchor, then delete it:
gcloud beta run domain-mappings list --region=us-central1 --project=PROJECT_ID
gcloud run services delete capsule-anchor --region=us-central1 --project=PROJECT_ID
```

(`ts.aac` and `anchor.aac` both survive as legacy aliases of `capsule-witness`; new library code
should default to `witness.aac`, with the old names honored via DNS mapping, not code branches.)


## CI deploy (Steven approves each run)

`.github/workflows/deploy.yml` deploys `capsule-witness` from a release tag. It never runs on push.

1. Actions > deploy > Run workflow, from `main`, with the tag (`v0.1.4`).
2. `resolve` turns the tag into a commit, refuses one that is not on `main`, and prints the commit in the run summary.
3. The `deploy` job waits in the `production` environment until Steven approves. His approve click is the gate.
4. It checks out exactly that commit (and stops if the tag moved meanwhile), notes the live DID document, and deploys with `gcloud run deploy capsule-witness --source . --labels git-sha=<12 chars>` (only a commit label besides the source, so env, secrets, Cloud SQL and public access stay as they are).
5. It fails unless the latest revision carries the commit label and takes all traffic (a service pinned to an older revision by a rollback must be moved with `update-traffic --to-latest` first), `/health` says `"ok": true` and the DID document is unchanged.

CI refuses to deploy while `did.json` is unreachable (it needs the identity from before); use the manual deploy above then. Rollback is the command in the section below. Google sign-in is workload identity federation; no key exists.

**One-time setup, by a `fluxxom` Owner.** Run `deploy/wif-setup.sh` (it prints the commands), then `deploy/wif-setup.sh --apply`, then set the two repository variables it prints. Until then the job is skipped. The `production` environment must keep Steven as required reviewer and accept the `main` branch only (runs start from `main`), and "Allow administrators to bypass" must be off (`can_admins_bypass: false`), or an admin can skip his click. The first dispatch is the check of the role set.

## High-availability (HA)

With Postgres as the backing store, multiple Cloud Run instances are safe:

- **Log integrity**: all instances write to the same Postgres database. Each registration
  (its duplicate check, checkpoint checks, append, receipt and tree head) runs under a
  Postgres advisory lock (`PostgresLogStore.writer_lock`), so instances append one at a time.
  `log_index` is the BIGINT primary key as a backstop: an index taken anyway (an instance
  without the lock, during a rollout) is refused with 429 and `Retry-After`, never a 500, and
  a request that waits more than 10 seconds in all for the instance's own queue and the
  lock gets the same answer. Postgres grants the lock to waiting instances in turn, and the
  whole registration is one transaction, so a dropped connection leaves no half state.
- **Dedup**: the `submitted_statements` table uses `ON CONFLICT (entry_hash) DO NOTHING`, so
  duplicate submissions from concurrent instances are idempotent.
- **STH refresh**: each instance re-signs and persists the Signed Tree Head on its own
  independent `CAPSULE_ANCHOR_STH_REFRESH_INTERVAL` timer. The singleton `signed_tree_heads` row
  is written through an atomic `(tree_size, timestamp)` compare-and-swap
  (`LogStore.put_sth`), so a slower writer can never move the persisted STH backwards relative to
  what a client already observed — verified under real multi-process concurrency in
  `packages/tests/test_sth_refresh_race.py`.
- **Rate limiter**: `_SlidingWindowLimiter` is per-process. For cluster-wide rate limiting, add
  Cloud Armor (`--security-policy`) in front of the Cloud Run service.
- **Recommended minimum HA config**:
  ```bash
  gcloud run services update capsule-witness \
    --region=us-central1 \
    --min-instances=1 \
    --max-instances=10 \
    --project=PROJECT_ID
  ```
  `--min-instances=1` avoids cold-start latency for the first request on a new instance.
- **Scaling**: what still grows with the log, the ceilings it sets (memory first), and the ranked
  fixes are in [docs/architecture/20-witness-scaling.md](../docs/architecture/20-witness-scaling.md).


## Key management and rotation

See [deploy/KEY-MANAGEMENT.md](KEY-MANAGEMENT.md) for the full key rotation story,
GCP KMS path, and historical-receipt verification.

## cloudbuild.yaml deploy

```bash
gcloud builds submit --config deploy/cloudbuild.yaml \
  --substitutions=_REGION=us-central1,_REGISTRY=us-central1-docker.pkg.dev/PROJECT_ID/anchor,_SIGNING_KEY_SECRET=capsule-anchor-signing-key,_GIT_SHA=$(s=$(git status --porcelain --untracked-files=all) && test -z "$s" && git rev-parse --short=12 HEAD) \
  --project=PROJECT_ID
```

The build uploads the working tree: with uncommitted changes the label is left empty, and the check says the
commit is unknown.

It updates the existing `capsule-witness` service (`_SERVICE`) and keeps the env vars and secret mounts it already has, so
the service must exist with `CAPSULE_ANCHOR_PUBLIC_HOST` set (Quick deploy above).

## Which commit is serving

```bash
PROJECT_ID=PROJECT_ID deploy/check_revision.sh          # against main on origin
PROJECT_ID=PROJECT_ID deploy/check_revision.sh v0.1.4   # against a release tag
```

It reads the `git-sha` label of every revision that takes traffic and exits 0 only when all carry the expected
commit. The CI deploy, the `cloudbuild.yaml` deploy and the commands in this file set the label. A hand-run deploy
that does not set it keeps the label of the deploy before, and the check then reports that commit, not the
new one: always pass `--update-labels=git-sha=...`.

## Uptime monitoring

Create a Cloud Monitoring uptime check on `/health` so a lasting DB-connectivity
failure pages on-call rather than going unnoticed (a failure of a few minutes, such
as Cloud SQL maintenance, does not: see the alert duration below):

```bash
# Create a public HTTPS uptime check on /health (pings every 1 min from global PoPs).
gcloud monitoring uptime create "capsule-anchor /health" \
  --resource-type=uptime-url \
  --resource-labels="host=anchor.agentactioncapsule.org,project_id=PROJECT_ID" \
  --path=/health \
  --period=1 \
  --timeout=10 \
  --project=PROJECT_ID
```

The check passes when the response is HTTP 200. A non-200 (including 500) triggers
a Cloud Monitoring alert if an alerting policy is attached. Set one up in the
Cloud Console: Monitoring → Alerting → Create policy → Uptime check policy →
notify via email or PagerDuty.

**Alert duration (2026-12-13, #189).** Cloud SQL maintenance makes the witness answer
503 for about 90 s, and the witness's own 10 s reconnect budget answers 503 with
Retry-After meanwhile (#169). The policies below fire only after the check has failed
for 5 minutes (condition `duration` 300s), so a short maintenance pages nobody. The
alignment period (60s) and the threshold (more than one failing region) are unchanged.

| Policy | ID | Duration before | Now |
| --- | --- | --- | --- |
| `capsule-anchor /health down` | `14333391501138905410` | 60s | 300s |
| `witness.aac /health (read) down` | `2801825438298172660` | 60s | 300s |
| `witness.aac /checkpoints (submit) down` | `9313543259723556806` | 60s | 300s |
| `countersign /health uptime failure` | `14592564315958224887` | 300s | unchanged |

`gcloud monitoring policies update --fields` cannot set conditions, and a
`--policy-from-file` update replaces the whole policy. Change a duration with the
Monitoring REST API instead, one policy at a time: export the policy first (rollback
copy), `PATCH https://monitoring.googleapis.com/v3/projects/fluxxom/alertPolicies/<ID>?updateMask=conditions`
with the full current `conditions` list (condition names kept) and only `duration`
changed, then read the policy back and diff it against the export (ignore
`mutationRecord`, which Google updates itself): anything but `duration` that differs
means restoring the export and stopping. The 60s alignment period above is the three
rewritten policies'; the countersign policy's is 300s.

The GitHub probe below applies the same 5 minutes to an outage: a sample with no 200
is retested every 30 s for 300 s and the run reports only if none answered 200. Slow
answers and the `tree_size` tripwire among the samples that did answer are alarms of
their own and report at once.

A policy is only as good as its channel: after creating or changing one, send
the channel a test notification (Monitoring → Alerting → Edit notification
channels → the channel → Send test notification) and confirm a named person got
it. An email channel nobody reads alerts nobody (#109).

Independently of Cloud Monitoring, `.github/workflows/witness-monitor.yml`
probes the hosted witness's `/health` every 15 minutes from GitHub Actions and
opens a `ci-red` issue in this repository when it gets no 200 for 5 minutes or is slow. It needs no
GCP access and sees only what an outside client sees, so the rate of 500s on
`POST /checkpoints` stays with the Cloud Monitoring policies.

Smoke-test the write path after each deploy (substitute a real 64-hex capsule_id):

```bash
# anchor a synthetic test capsule — no real customer data
curl -s -X POST https://anchor.agentactioncapsule.org/v1/digest \
  -H "Content-Type: application/json" \
  -d '{"capsule_id":"0000000000000000000000000000000000000000000000000000000000000001"}' \
  | python3 -m json.tool

# verify /health reports ok=true and tree_size > 0
curl -s https://anchor.agentactioncapsule.org/health | python3 -m json.tool

# verify /anchor/sth returns a signed tree head
curl -s https://anchor.agentactioncapsule.org/anchor/sth | python3 -m json.tool
```

---

## 🔴 Pre-flight: `--source .` silently drops anything `.gitignore` excludes

**Incident, 2026-09-18, `scitt-verifier`.** A `gcloud run deploy --source .` failed with
*"The user-provided container failed to start and listen on the port defined provided by the
PORT=8080 environment variable."* The cause was not the port.

`scitt-cose/.gitignore` line 5 contains `dist/`, and the repo had **no `.gcloudignore`**. When
`.gcloudignore` is absent, `gcloud` auto-generates one that **respects `.gitignore`** — so
`viewer/dist/aac-crypto.js` was stripped from the upload. `hosted_profiles/hosted.py` reads that
bundle **at import**, so the import raised, nothing ever bound to 8080, and the health check timed
out with a message that points at the port.

**The trap:** the file was tracked in git (force-added past the ignore rule) and present in the
working tree, and **`docker build` succeeded locally** — there is no `.dockerignore`, so a local
build copies everything. Only the `--source .` upload path drops it. A green local container is not
evidence that a source deploy will work.

### Before any `gcloud run deploy --source .`, in this order

```bash
git fetch origin && git status && git pull --ff-only origin main   # deploy the remote, not a stale tree

# 1. See exactly what will be uploaded, and grep for anything the app needs at import
gcloud meta list-files-for-upload . | grep -E '<path-the-app-reads-at-import>'

# 2. Capture the current revision so rollback is one command
gcloud run services describe <SERVICE> --project=<PROJECT> --region=us-central1 \
  --format='value(status.latestReadyRevisionName)'
```

If step 1 prints nothing, **stop** — add a `.gcloudignore`. Do **not** write
`#!include:.gitignore`: that reintroduces the offending rule, and gitignore semantics make
re-including a path inside an excluded directory unreliable. Write the exclusions explicitly, and
the fallback to `.gitignore` stops entirely:

```
.git/
.github/
__pycache__/
*.py[cod]
.venv/
venv/
node_modules/
.pytest_cache/
*.egg-info/
build/
```

**Commit the `.gcloudignore`.** Without it in the repo the next deploy hits this again.

### Rollback

```bash
gcloud run services update-traffic <SERVICE> --project=<PROJECT> --region=us-central1 \
  --to-revisions=<OLD_REVISION>=100
```

A failed revision never receives traffic — the previous revision keeps serving, so a failed deploy
is not an outage. Confirm with a `curl` against the public hostname before doing anything else.

### Applies to every service deployed from source

`capsule-witness` (this repo) and `scitt-verifier` (`scitt-cose`) both deploy with `--source .`.
Any repo that (a) ignores a directory in `.gitignore` and (b) reads a file from that directory at
import or startup carries this defect until it has a `.gcloudignore`. **Audit the whole list, not
just the service that failed.**
