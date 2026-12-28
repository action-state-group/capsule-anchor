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

## 2. Take (or wait for) a backup

```bash
gcloud sql backups create --instance=capsule-anchor-pg --project=PROJECT_ID \
  --description="restore-drill baseline"
gcloud sql backups list --instance=capsule-anchor-pg --project=PROJECT_ID
```

## 3. Capture the expected floor from the LIVE instance

Record the live tree size and root before restoring, so step 5 has something
to compare against:

```bash
curl -s https://witness.agentactioncapsule.org/health | python3 -m json.tool
# note tree_size and latest_root_hash; step 5 takes both
```

## 4. Clone to a SCRATCH instance — never restore onto prod in place

`gcloud sql instances clone` creates a brand-new instance from the source's
current state (or a `--point-in-time`); it never touches the source. This is
the safe drill shape — prod is never the restore target.

```bash
gcloud sql instances clone capsule-anchor-pg capsule-anchor-pg-restore-drill \
  --project=PROJECT_ID
```

This can take several minutes. Poll with:

```bash
gcloud sql operations list --instance=capsule-anchor-pg-restore-drill --project=PROJECT_ID
```

## 5. Verify the restored data, not just that the clone exists

Connect via the Cloud SQL Auth Proxy (IAM-authenticated, no public IP needed
on the scratch instance) and run the integrity check directly against it —
this checks the append-only hash chain, not just "the app started":

```bash
cloud-sql-proxy PROJECT_ID:us-central1:capsule-anchor-pg-restore-drill --port 6543 &

export PGPASSWORD=$(gcloud secrets versions access latest --secret=capsule-anchor-database-url \
  --project=PROJECT_ID | grep -oE 'capsule_anchor:[^@]+@' | sed 's/capsule_anchor://;s/@//')
python3 deploy/verify_restore.py "postgresql://capsule_anchor@127.0.0.1:6543/capsule_anchor" \
  --expect-size TREE_SIZE --expect-root LATEST_ROOT_HASH
unset PGPASSWORD
```

Expect two `PASS` lines. Fewer entries than `TREE_SIZE` means the clone's point
in time is earlier than the `/health` reading: read `/health` before you clone.
A password with URL escapes in the secret must be decoded before it goes into
`PGPASSWORD`. The table is `log_entries` (`PostgresLogStore`,
`packages/capsule_anchor/anchoring/store.py`).

## 6. Tear down the scratch instance

The drill is done once step 5 passes. Don't leave a second billed Cloud SQL
instance running:

```bash
gcloud sql instances delete capsule-anchor-pg-restore-drill --project=PROJECT_ID --quiet
```

## Result log

Record each drill here (date and result) so "when was a restore last tested" has
an answer:

| Date | Result | Notes |
|---|---|---|
| 2026-09-01 | PASS: 534 entries, contiguous, unbroken hash chain, same `tree_size` as live | First drill. Automated backups and point-in-time recovery were off before it and were enabled first. The root was not compared (added to the script later). |
