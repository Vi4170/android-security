"""Classify whether a local commit can be pushed safely. Read-only: never fetches or pushes.

    python scripts/push_state.py cc14143          # after `git fetch`, from the repository

Cases (see the Stage 7 push rule): ALREADY_PUSHED, FAST_FORWARD, DIVERGED, MISSING_COMMIT,
NO_UPSTREAM. Only FAST_FORWARD may be pushed, and only with a plain `git push`.
"""

from __future__ import annotations

import subprocess
import sys


def _git(repo: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True, timeout=30)


def classify(repo: str, commit: str) -> tuple[str, str]:
    """(case, detail) for pushing `commit` (which must be HEAD or an ancestor of it)."""
    if _git(repo, "cat-file", "-e", f"{commit}^{{commit}}").returncode:
        return "MISSING_COMMIT", f"{commit} does not exist locally"
    upstream = _git(repo, "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}")
    if upstream.returncode:
        return "NO_UPSTREAM", "the current branch has no upstream"
    up = upstream.stdout.strip()
    if _git(repo, "merge-base", "--is-ancestor", commit, up).returncode == 0:
        return "ALREADY_PUSHED", f"{commit} is already in {up}"
    if _git(repo, "merge-base", "--is-ancestor", commit, "HEAD").returncode:
        return "DIVERGED", f"{commit} is not on the current branch"
    ahead, behind = _git(repo, "rev-list", "--left-right", "--count", f"HEAD...{up}").stdout.split()
    if behind != "0":
        return "DIVERGED", f"HEAD is {ahead} ahead and {behind} behind {up}"
    return "FAST_FORWARD", f"HEAD is {ahead} ahead of {up}; a plain push fast-forwards it"


if __name__ == "__main__":
    case, detail = classify(".", sys.argv[1])
    print(f"{case}: {detail}")
    sys.exit(0 if case in ("ALREADY_PUSHED", "FAST_FORWARD") else 1)
