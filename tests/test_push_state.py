"""The Stage 7 push decision, on throwaway local repositories (no real remote is touched)."""

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from push_state import classify  # noqa: E402

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t",
                           "-c", "commit.gpgsign=false", *args],
                          capture_output=True, text=True, check=True).stdout.strip()


def commit(repo, name):
    (Path(repo) / name).write_text(name)
    git(repo, "add", name)
    git(repo, "commit", "-q", "-m", name)
    return git(repo, "rev-parse", "HEAD")


@pytest.fixture
def repos(tmp_path):
    """(bare 'remote', local clone tracking it, a second clone) with one shared commit."""
    remote, local, other = tmp_path / "remote.git", tmp_path / "local", tmp_path / "other"
    subprocess.run(["git", "init", "-q", "--bare", "-b", "master", str(remote)], check=True)
    subprocess.run(["git", "clone", "-q", str(remote), str(local)], check=True,
                   capture_output=True)
    git(local, "checkout", "-q", "-b", "master")
    commit(local, "base")
    git(local, "push", "-q", "-u", "origin", "master")
    subprocess.run(["git", "clone", "-q", str(remote), str(other)], check=True,
                   capture_output=True)
    return remote, local, other


def test_fast_forward(repos):
    _, local, _ = repos
    stage7 = commit(local, "stage7")
    assert classify(str(local), stage7)[0] == "FAST_FORWARD"


def test_already_pushed(repos):
    _, local, _ = repos
    stage7 = commit(local, "stage7")
    git(local, "push", "-q")
    assert classify(str(local), stage7)[0] == "ALREADY_PUSHED"
    assert classify(str(local), stage7[:7])[0] == "ALREADY_PUSHED"  # short hash


def test_diverged(repos):
    _, local, other = repos
    stage7 = commit(local, "stage7")
    commit(other, "elsewhere")
    git(other, "push", "-q")
    git(local, "fetch", "-q")
    case, detail = classify(str(local), stage7)
    assert case == "DIVERGED" and "1 ahead and 1 behind" in detail


def test_missing_commit(repos):
    _, local, _ = repos
    assert classify(str(local), "0" * 40)[0] == "MISSING_COMMIT"
    assert classify(str(local), "cc14143")[0] == "MISSING_COMMIT"


def test_no_upstream(tmp_path):
    subprocess.run(["git", "init", "-q", "-b", "master", str(tmp_path)], check=True)
    head = commit(tmp_path, "only")
    assert classify(str(tmp_path), head)[0] == "NO_UPSTREAM"


def test_never_pushes(repos):
    remote, local, _ = repos
    before = git(remote, "rev-parse", "master")
    classify(str(local), commit(local, "stage7"))
    assert git(remote, "rev-parse", "master") == before
