"""Which suite made a run or a score: the checkout's commit and the lock file's digest.

A score read later says what produced it, so a number that moved can be traced to a
changed pin, answer key or harness commit instead of passing for the same measurement.
"""

import json
import subprocess
from pathlib import Path
from typing import Any

LOCK_FILE = "suite.lock.json"


def _git(root: Path, *args: str) -> str:
    """git's answer in ``root``, or "" when it isn't a checkout or git is missing."""
    try:
        done = subprocess.run(
            ["git", "-C", str(root), *args], capture_output=True, text=True, check=True, timeout=30
        )
    except OSError, subprocess.SubprocessError:
        return ""
    return done.stdout.strip()


def suite_commit(root: Path) -> str:
    """The checkout's commit, ending in ``-dirty`` when tracked files differ from it
    (results and caches are untracked, so they don't count); "" outside git."""
    head = _git(root, "rev-parse", "--verify", "HEAD")
    if not head:
        return ""
    changed = _git(root, "status", "--porcelain", "--untracked-files=no")
    return f"{head}-dirty" if changed else head


def _lock(root: Path) -> dict[str, Any]:
    path = root / LOCK_FILE
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}


def lock_digest(root: Path) -> str:
    """The committed lock file's digest: it changes whenever a pin or a pinned key does."""
    return str(_lock(root).get("digest", ""))


def pinned_keys(root: Path) -> dict[str, str]:
    """Answer-key name -> the digest the lock file pins for it."""
    return {str(name): str(value) for name, value in _lock(root).get("keys", {}).items()}
