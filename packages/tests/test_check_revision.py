"""``deploy/check_revision.sh`` against a fake ``gcloud`` and a throwaway repository."""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

_SCRIPT = Path(__file__).resolve().parents[2] / "deploy" / "check_revision.sh"

_GCLOUD = """#!/usr/bin/env python3
import json, os, sys
state = json.load(open(os.environ["FAKE_CLOUD"]))
if sys.argv[2] == "services":
    print(json.dumps({"metadata": {"generation": 2}, "status": {
        "observedGeneration": int(os.environ.get("FAKE_OBSERVED", "2")),
        "conditions": [{"type": "Ready", "status": "True"}],
        "traffic": [{"revisionName": name, "percent": percent} for name, percent, _ in state]}}))
else:
    sha = next(sha for name, _, sha in state if name == sys.argv[4])
    print(json.dumps({"metadata": {"labels": {"git-sha": sha} if sha else {}}}))
"""


@pytest.fixture
def repo(tmp_path):
    """A clone two commits long, a fake gcloud, and a runner of the script in it."""
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull,
           "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.org",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.org"}

    def git(where, *args):
        return subprocess.run(["git", "-C", str(where), *args], env=env, check=True,
                              capture_output=True, text=True).stdout.strip()

    origin, clone, bin_dir = tmp_path / "origin", tmp_path / "clone", tmp_path / "bin"
    origin.mkdir()
    git(origin, "init", "-q", "-b", "main")
    git(origin, "commit", "-q", "--allow-empty", "-m", "one")
    old = git(origin, "rev-parse", "HEAD")[:12]
    git(origin, "tag", "v1")
    git(tmp_path, "clone", "-q", str(origin), str(clone))
    git(origin, "commit", "-q", "--allow-empty", "-m", "two")
    new = git(origin, "rev-parse", "HEAD")[:12]
    bin_dir.mkdir()
    (bin_dir / "gcloud").write_text(_GCLOUD)
    (bin_dir / "gcloud").chmod(0o755)

    def check(serving, *args, observed="2"):
        (tmp_path / "cloud.json").write_text(json.dumps(serving))
        return subprocess.run(
            ["bash", str(_SCRIPT), *args], cwd=clone, capture_output=True, text=True, timeout=60,
            env={**env, "PATH": f"{bin_dir}{os.pathsep}{env['PATH']}", "PROJECT_ID": "p",
                 "FAKE_CLOUD": str(tmp_path / "cloud.json"), "FAKE_OBSERVED": observed},
        )

    check.origin, check.clone, check.git = origin, clone, git
    return check, old, new


def test_the_fetched_main_is_expected(repo):
    check, _, new = repo
    result = check([["r2", 100, new]])
    assert result.returncode == 0, result.stdout + result.stderr
    assert f"PASS: r2 (100% of traffic) is labelled {new}" in result.stdout


@pytest.mark.parametrize(
    ("sha", "message"),
    [("old", "1 commit(s) behind"), ("", "has no git-sha label"), ("f" * 12, "not an ancestor")],
)
def test_anything_else_fails(repo, sha, message):
    check, old, _ = repo
    result = check([["r1", 100, old if sha == "old" else sha]])
    assert result.returncode == 1 and message in result.stdout, result.stdout + result.stderr


def test_every_revision_with_traffic_counts_and_one_without_does_not(repo):
    check, old, new = repo
    assert check([["r2", 90, new], ["r1", 10, old]]).returncode == 1
    assert check([["r2", 100, new], ["r1", 0, old]]).returncode == 0
    assert check([["r1", 0, old]]).returncode == 1


def test_a_release_tag_can_be_expected(repo):
    check, old, _ = repo
    assert check([["r1", 100, old]], "v1").returncode == 0
    assert check([["r1", 100, old]], "v9").returncode == 2


def test_an_unfinished_change_or_missing_traffic_fails(repo):
    check, _, new = repo
    assert check([["r2", 100, new]], observed="1").returncode != 0
    assert check([["r2", 90, new]]).returncode != 0
    assert check([]).returncode != 0


def test_only_a_tag_origin_still_has_counts(repo):
    check, old, _ = repo
    check.git(check.clone, "branch", "v9", "HEAD")
    assert check([["r1", 100, old]], "v9").returncode == 2
    check.git(check.clone, "fetch", "-q", "--tags", "origin")
    check.git(check.origin, "tag", "-d", "v1")
    assert check([["r1", 100, old]], "v1").returncode == 2


def test_a_refspec_is_not_a_tag_name(repo):
    check, old, _ = repo
    result = check([["r1", 100, old]], "v1:refs/heads/written")
    assert result.returncode == 2 and "not a tag name" in result.stderr
    assert "written" not in check.git(check.clone, "branch", "--list")
