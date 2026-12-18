### Fixed

- **A Cloud Build deploy keeps the ML-DSA Receipt keys (#203).** `deploy/cloudbuild.yaml` now lists
  `CAPSULE_ANCHOR_RECEIPT_MLDSA65_KEY` and `CAPSULE_ANCHOR_RECEIPT_MLDSA87_KEY` (secrets from the new
  `_MLDSA65_KEY_SECRET` and `_MLDSA87_KEY_SECRET` substitutions) next to the signing key and database URL, and
  uses `--update-secrets` so other mounts, such as the retired-keys file, stay. Before, its `--set-secrets`
  replaced the list and dropped them. `deploy/DEPLOY.md` no longer has the operator pass the full list by hand.
- **`deploy/cloudbuild.yaml` can update the hosted witness (#205).** It targets `capsule-witness` by default and
  uses `--update-env-vars`, so a deploy keeps `CAPSULE_ANCHOR_PUBLIC_HOST`, the consistency-proof setting and the
  public log it had, instead of replacing them. The documented `--substitutions` example is now one shell argument.
