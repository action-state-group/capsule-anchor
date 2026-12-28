#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Which commit is the witness serving, and is it the one expected?
#
# Reads the `git-sha` label of every revision that takes traffic (the deploy
# workflow and cloudbuild.yaml set it) and compares it with the expected commit:
# origin/main after a fetch, or the ref given as the argument (a release tag).
# Exit 0 only when every one of them carries that commit. A revision without the
# label fails: nothing else about it says which commit it holds. Read-only.
#
# Usage:
#   PROJECT_ID=... deploy/check_revision.sh [ref]

set -euo pipefail

PROJECT_ID="${PROJECT_ID:?set PROJECT_ID}"
SERVICE="${SERVICE:-capsule-witness}"
REGION="${REGION:-us-central1}"
REF="${1:-origin/main}"

git fetch --quiet --tags origin
EXPECTED=$(git rev-parse --verify --quiet "${REF}^{commit}") || { echo "no such commit: ${REF}" >&2; exit 2; }
EXPECTED=${EXPECTED:0:12}
echo "expected: ${EXPECTED} (${REF})"

SERVING=$(gcloud run services describe "${SERVICE}" --project="${PROJECT_ID}" --region="${REGION}" --format=json |
  python3 -c 'import json, sys
for t in json.load(sys.stdin)["status"]["traffic"]:
    if t.get("percent"):
        print(t["revisionName"], t["percent"])')
[[ -n "${SERVING}" ]] || { echo "FAIL: no revision takes traffic"; exit 1; }

status=0
while read -r revision percent; do
  sha=$(gcloud run revisions describe "${revision}" --project="${PROJECT_ID}" --region="${REGION}" --format=json </dev/null |
    python3 -c 'import json, sys
print(json.load(sys.stdin)["metadata"].get("labels", {}).get("git-sha", ""))')
  if [[ "${sha}" == "${EXPECTED}" ]]; then
    echo "PASS: ${revision} (${percent}% of traffic) is ${sha}"
    continue
  fi
  status=1
  if [[ -z "${sha}" ]]; then
    echo "FAIL: ${revision} (${percent}% of traffic) has no git-sha label: its commit is unknown"
  elif git merge-base --is-ancestor "${sha}" "${EXPECTED}" 2>/dev/null; then
    echo "FAIL: ${revision} (${percent}% of traffic) is ${sha}, $(git rev-list --count "${sha}..${EXPECTED}") commit(s) behind"
  else
    echo "FAIL: ${revision} (${percent}% of traffic) is ${sha}, which is not an ancestor of the expected commit"
  fi
done <<<"${SERVING}"
exit "${status}"
