"""run.json round-trips through RunRecord without changing a byte, and loads typed."""

import json
from pathlib import Path

from conftest import run_json, write
from insidia_bench.enums import Mode, RunStatus
from insidia_bench.records import load_run


def test_run_json_round_trips_unchanged(tmp_path: Path) -> None:
    original = write(tmp_path, "a/run.json", json.dumps(json.loads(run_json()), indent=1))
    copy = tmp_path / "b"
    copy.mkdir()
    load_run(original.parent).write(copy)
    assert (copy / "run.json").read_text() == original.read_text()


def test_load_run_parses_enums(tmp_path: Path) -> None:
    write(tmp_path, "run.json", run_json(status="target-error", mode="dast"))
    run = load_run(tmp_path)
    assert run.status is RunStatus.TARGET_ERROR and run.mode is Mode.DAST
    assert run.roots == ("/view",)


def test_a_run_json_written_before_versions_were_recorded_still_loads(tmp_path: Path) -> None:
    fields = json.loads(run_json())
    for added in ("schema", "error", "parallel_jobs", "suite_commit", "suite_lock"):
        del fields[added]
    write(tmp_path, "run.json", json.dumps(fields))
    run = load_run(tmp_path)
    assert run.error == "" and run.suite_commit == "" and run.parallel_jobs == 1
    run.write(tmp_path)  # written back in today's format, which says so
    assert json.loads((tmp_path / "run.json").read_text())["schema"] == 2
