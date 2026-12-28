# AGENTS.md

How to build, test and change this repository, the transparency service for
the Agent Action Capsule specification (`capsule_anchor/`), for coding agents
and new contributors. The scope rules (review gates) and the DCO are in
[CONTRIBUTING.md](CONTRIBUTING.md); read it before your first change. Releases
follow [RELEASING.md](RELEASING.md), and vulnerabilities go to
[SECURITY.md](SECURITY.md).

## Prerequisites

- Python 3.11 or later. CI runs 3.11 and 3.12.
- [uv](https://docs.astral.sh/uv/), for `scripts/check.sh` (it provides both
  Pythons).
- Postgres for the Postgres phase: `CAPSULE_ANCHOR_TEST_DATABASE_URL`, or a
  local `initdb` and `pg_ctl` (`brew install postgresql@17`).

## Before every push

Run `scripts/check.sh`. It runs what CI runs on pull requests and main; its
header and CONTRIBUTING.md, "Dev setup", name the two steps it cannot run.
It also runs only the leak lint's scanner tests: the lint itself needs a term
list held as a repository secret, so it runs only in CI.

```bash
pip install -e ".[dev]"
pytest -q
ruff check .
```

The dependency check there judges with this tree's own allowlist. CI also
requires the base branch's list on a pull request, so a change that adds a
dependency and lists it together passes locally and fails in CI.

## Rules

- The leak lint (`.github/leak_lint.py`) fails a pull request that brings
  internal workflow text into this public repository: a bracketed task id, or a
  term from a list held in a repository secret. Never add the list here.
- Sign off every commit (`git commit -s`).
- This repository is public. The neutrality check scans every pull request for
  a reserved vocabulary held in a repository secret; never add the list here.
- Dependencies on other `action-state-group` repositories are limited to those
  in `.github/neutrality-dependencies.json`. Adding one takes a separate pull
  request that lists the repository there first. When the organisation
  publishes a new package name, add it to `packages` in that file: an unlisted
  bare name is treated as third-party.
- The digest-only, product-free and spec-first gates in CONTRIBUTING.md are
  review gates.
