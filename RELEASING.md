# Releasing capsule-anchor

A release is a version bump merged to `main`, then a `v*` tag on the merge commit. Releasing and
deploying are separate steps: a tag deploys nothing.

## 1. Prepare the release pull request

1. Set the new version in `pyproject.toml` (`[project] version`). It is the only place the version is
   written: the served API version and `importlib.metadata` read it, and
   `packages/tests/test_version.py` fails when they differ (reinstall after a bump:
   `pip install -e .`).
2. In `CHANGELOG.md`, rename `[Unreleased]` to `[<version>] — <date>` and start a new empty
   `[Unreleased]`. Write the entries from the merged pull requests since the last tag
   (`git log <last tag>..main`), never from memory. Add an "Upgrading from <previous>" list when
   an upgrade needs an operator step.
3. Run the local check, `scripts/check.sh` (the CI jobs on Python 3.11 and 3.12, the Postgres
   job, the hostname lint, the DCO check and the local-witness check).
4. Open the pull request. Every commit is signed off (`git commit -s`; the DCO check enforces it).
   A maintainer reviews and merges it.

## 2. Tag

After the merge, tag the merge commit and push the tag:

```bash
git fetch origin
git tag -s v<version> <merge commit>   # or -a, if you do not sign
git push origin v<version>
```

The tag is the release. Check it with `git ls-remote --tags origin v<version>`. Never move or
reuse a tag.

## 3. Publish

capsule-anchor is installed from the repository at a tag. Publishing to PyPI is not set up yet; a
publish workflow is open as
[capsule-anchor#57](https://github.com/action-state-group/capsule-anchor/pull/57). Until it
merges, a release is the tag.

## 4. Deploy the public witness (a separate approval)

This step concerns Action State Group's own instance, one operator's deployment that is not part of this project or of the donation, carries no service-level commitment and is not required; anyone may run their own. Deploying `witness.agentactioncapsule.org` is the manual `deploy` workflow in
`.github/workflows/deploy.yml`, run from `main` with an existing tag, and it starts only after the
`production` environment's required reviewer approves. See `deploy/DEPLOY.md`, "CI deploy".
Releasing never deploys.

## Rotating the signing key

A key rotation is an operations step, not a release: see `deploy/KEY-MANAGEMENT.md`, including adding
the outgoing key to `CAPSULE_ANCHOR_RETIRED_KEYS_FILE` so earlier receipts keep resolving their key.
