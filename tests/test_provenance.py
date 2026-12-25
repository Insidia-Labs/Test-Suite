"""What made a run and a score is recorded: the suite's commit and its lock file."""

import json
import subprocess
from pathlib import Path

from conftest import write
from insidia_bench.provenance import lock_digest, suite_commit


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


def test_suite_commit_names_the_checkout_and_marks_uncommitted_changes(tmp_path: Path) -> None:
    assert suite_commit(tmp_path) == ""  # not a git checkout
    _git(tmp_path, "init", "-q")
    _git(
        tmp_path,
        "-c",
        "user.name=t",
        "-c",
        "user.email=t@t",
        "commit",
        "-q",
        "--allow-empty",
        "-m",
        "x",
    )
    write(tmp_path, "a.txt", "1")
    _git(tmp_path, "add", "a.txt")
    _git(tmp_path, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "a")
    clean = suite_commit(tmp_path)
    assert len(clean) == 40
    write(tmp_path, "a.txt", "2")
    assert suite_commit(tmp_path) == clean + "-dirty"
    write(tmp_path, "untracked.txt", "x")  # results/ and caches are untracked: not dirty
    _git(tmp_path, "checkout", "-q", "a.txt")
    assert suite_commit(tmp_path) == clean


def test_lock_digest_reads_the_committed_lock_file(tmp_path: Path) -> None:
    assert lock_digest(tmp_path) == ""
    write(tmp_path, "suite.lock.json", json.dumps({"digest": "abc", "pins": []}))
    assert lock_digest(tmp_path) == "abc"
