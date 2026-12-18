### Fixed

- **A Cloud Build deploy keeps the ML-DSA Receipt keys (#203).** `deploy/cloudbuild.yaml` now lists
  `CAPSULE_ANCHOR_RECEIPT_MLDSA65_KEY` and `CAPSULE_ANCHOR_RECEIPT_MLDSA87_KEY` (secrets from the new
  `_MLDSA65_KEY_SECRET` and `_MLDSA87_KEY_SECRET` substitutions) next to the signing key and database URL, and
  uses `--update-secrets` so other mounts, such as the retired-keys file, stay. Before, its `--set-secrets`
  replaced the list and dropped them. `deploy/DEPLOY.md` no longer has the operator pass the full list by hand.
