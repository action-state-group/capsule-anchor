# Backup / restore drill for the witness log store

The witness log (`log_entries` and related tables) lives in Cloud SQL
Postgres (`capsule-anchor-pg`). "We have backups configured" is not the same
claim as "a restore actually works" — this runbook is the second claim, and
it must be re-run (not just re-read) before any date where the witness is
depended on publicly.

## 1. Confirm backups + PITR are enabled

```bash
gcloud sql instances describe capsule-anchor-pg --project=PROJECT_ID \
  --format="yaml(settings.backupConfiguration)"
```

Expect `enabled: true`, `pointInTimeRecoveryEnabled: true`. If `enabled: false`,
fix that first — nothing below has anything to restore from:

```bash
gcloud sql instances patch capsule-anchor-pg --project=PROJECT_ID \
  --backup-start-time=05:00 \
  --enable-point-in-time-recovery \
  --retained-transaction-log-days=7 \
  --retained-backups-count=7
```

## 2. Read the live head, then take a backup

Read the head first, so that the backup holds everything it covers. `tree_size`
and `root_hash` must come from the same answer:

```bash
curl -sf https://witness.agentactioncapsule.org/anchor/sth         # tree_size, root_hash
curl -sf https://witness.agentactioncapsule.org/anchor/log-pubkey  # pubkey_hex

gcloud sql backups create --instance=capsule-anchor-pg --project=PROJECT_ID \
  --description="restore-drill baseline"
gcloud sql backups list --instance=capsule-anchor-pg --project=PROJECT_ID  # note its ID
```

## 3. Restore that backup into a SCRATCH instance

Never restore onto the live instance: `--restore-instance` is always the drill
instance, which is overwritten. Create it with the live instance's version and a
tier and storage no smaller:

```bash
gcloud sql instances describe capsule-anchor-pg --project=PROJECT_ID \
  --format="value(databaseVersion,region,settings.tier,settings.dataDiskSizeGb)"
gcloud sql instances create capsule-anchor-pg-restore-drill --project=PROJECT_ID \
  --database-version=DATABASE_VERSION --region=REGION --tier=TIER --storage-size=SIZE_GB
gcloud sql backups restore BACKUP_ID --project=PROJECT_ID \
  --restore-instance=capsule-anchor-pg-restore-drill --backup-instance=capsule-anchor-pg
```

## 4. Verify the restored data, not only that the instance exists

Run the check through the Cloud SQL Auth Proxy, which authenticates with IAM; no
authorized network is needed. The URL in the secret is used as it is, with only
the host and port replaced, so its password never reaches a command line:

```bash
python3 -m pip install ".[postgres]"
(
  set -eu
  instance=PROJECT_ID:REGION:capsule-anchor-pg-restore-drill
  # A socket in a new directory: only the proxy started here can answer on it.
  sockets="$(mktemp -d /tmp/drill.XXXXXX)"
  cloud-sql-proxy --unix-socket "$sockets" "$instance" &
  proxy=$!
  trap 'kill "$proxy"; rm -rf "$sockets"' EXIT
  sleep 10
  DATABASE_URL="$(gcloud secrets versions access latest \
    --secret=capsule-anchor-database-url --project=PROJECT_ID)"
  export DATABASE_URL
  python3 deploy/verify_restore.py --host "$sockets/$instance" --port 5432 \
    --public-key PUBKEY_HEX --expect-size TREE_SIZE --expect-root ROOT_HASH
)
```

It passes with three `PASS` lines and no `NOT CHECKED` line. If the connection
fails, the proxy was not ready or did not start: read its output and run the
block again. The table is
`log_entries` (`PostgresLogStore`, `packages/capsule_anchor/anchoring/store.py`).

## 5. Tear down the scratch instance

The drill is done once step 4 passes. Do not leave a second billed instance
running:

```bash
gcloud sql instances delete capsule-anchor-pg-restore-drill --project=PROJECT_ID --quiet
```

## Result log

Record each drill here (date and result) so "when was a restore last tested" has
an answer:

| Date | Result | Notes |
|---|---|---|
| 2026-09-01 | PASS: 534 entries, contiguous, unbroken hash chain, same `tree_size` as live | First drill, on a clone of the live instance. Automated backups and point-in-time recovery were off before it and were enabled first. The root and the signatures were not checked (added to the script later). |
