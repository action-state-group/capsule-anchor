#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Which commit is the witness serving, and is it the one expected?
#
# Reads the `git-sha` label of every revision that takes traffic (the deploy
# workflow and cloudbuild.yaml set it) and compares it with the expected commit:
# origin's main, or the release tag on origin given as the argument. Exit 0 only
# when the service has finished its last change, its traffic adds up to 100% and
# every revision in it is labelled with that commit. The label is what the deploy
# said it built, not a proof of the image's content. Read-only.
#
# Usage:
#   PROJECT_ID=... deploy/check_revision.sh [release-tag]

set -euo pipefail

PROJECT_ID="${PROJECT_ID:?set PROJECT_ID}"
SERVICE="${SERVICE:-capsule-witness}"
REGION="${REGION:-us-central1}"
REF="${1:-origin/main}"

# Fetched by name, so that a local branch or a tag since deleted cannot stand in.
ref="refs/heads/main"
[[ $# -eq 0 ]] || ref="refs/tags/$1"
# A name, never a refspec that could write a local ref.
git check-ref-format "${ref}" || { echo "not a tag name: ${1:-}" >&2; exit 2; }
git fetch --quiet --no-tags origin "${ref}" || { echo "origin has no ${ref}" >&2; exit 2; }
EXPECTED=$(git rev-parse --verify --quiet 'FETCH_HEAD^{commit}') || { echo "${ref} is not a commit" >&2; exit 2; }
EXPECTED=${EXPECTED:0:12}
echo "expected: ${EXPECTED} (origin ${ref})"

SERVING=$(gcloud run services describe "${SERVICE}" --project="${PROJECT_ID}" --region="${REGION}" --format=json |
  python3 -c 'import json, sys
service = json.load(sys.stdin)
status = service["status"]
ready = any(c["type"] == "Ready" and c["status"] == "True" for c in status.get("conditions", []))
if not ready or status.get("observedGeneration") != service["metadata"]["generation"]:
    sys.exit("FAIL: the service has not finished its last change")
traffic = [t for t in status.get("traffic", []) if t.get("percent")]
if sum(t["percent"] for t in traffic) != 100:
    sys.exit("FAIL: the traffic listed does not add up to 100%")
for t in traffic:
    print(t["revisionName"], t["percent"])')

status=0
checked=0
# Words, not a here-document: a loop whose input could not be made must not pass.
set -- ${SERVING}
while [[ $# -ge 2 ]]; do
  revision=$1 percent=$2
  shift 2
  sha=$(gcloud run revisions describe "${revision}" --project="${PROJECT_ID}" --region="${REGION}" --format=json |
    python3 -c 'import json, sys
print(json.load(sys.stdin)["metadata"].get("labels", {}).get("git-sha", ""))')
  checked=$((checked + percent))
  if [[ "${sha}" == "${EXPECTED}" ]]; then
    echo "PASS: ${revision} (${percent}% of traffic) is labelled ${sha}"
    continue
  fi
  status=1
  if [[ -z "${sha}" ]]; then
    echo "FAIL: ${revision} (${percent}% of traffic) has no git-sha label: its commit is unknown"
  elif git merge-base --is-ancestor "${sha}" "${EXPECTED}" 2>/dev/null; then
    echo "FAIL: ${revision} (${percent}% of traffic) is labelled ${sha}, $(git rev-list --count "${sha}..${EXPECTED}") commit(s) behind"
  else
    echo "FAIL: ${revision} (${percent}% of traffic) is labelled ${sha}, which is not an ancestor of the expected commit"
  fi
done
[[ "${checked}" -eq 100 ]] || { echo "FAIL: not every revision with traffic was checked"; exit 1; }
exit "${status}"
