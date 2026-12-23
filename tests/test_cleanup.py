"""ibench clean finds what the suite made that nothing reads any more, and only that."""

import subprocess
from pathlib import Path
from typing import Any

import pytest

from conftest import write
from insidia_bench.catalog.models import ToolMode, ToolSpec
from insidia_bench.enums import Mode, OutputFormat
from insidia_bench.paths import SuitePaths
from insidia_bench.run import cleanup

CHECK = "20261223T153921Z-t-sast-2cdf4f"


def test_leftover_files_are_those_no_run_or_manifest_needs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("IBENCH_VIEWS_DIR", str(tmp_path / "views"))
    paths = SuitePaths(tmp_path / "suite")
    write(paths.results, "done/run.json", "{}")
    (paths.results / "running").mkdir()  # no run.json yet: in progress
    for name in ("done", "deleted"):
        write(paths.cache, f"private/{name}/path_map.json", "{}")
    for name in (CHECK, "20261119T232052Z-t-sast-e39fbe"):
        write(paths.cache, f"checks/{name}/check.json", "{}")
    for name in ("done", "running", "deleted"):
        (paths.views / name).mkdir(parents=True)
    tool = ToolSpec(
        "t",
        "T",
        "1",
        "s",
        "MIT",
        {Mode.SAST: ToolMode("x", OutputFormat.SARIF)},
        verified={Mode.SAST: CHECK},
    )
    found = cleanup.leftover_files(paths, [tool])
    assert found == [
        paths.cache / "private" / "deleted",  # its run is gone; rescoring can't need it
        paths.cache / "checks" / "20261119T232052Z-t-sast-e39fbe",  # no manifest names it
        paths.views / "deleted",
        paths.views / "done",  # the run finished: its view is a leftover
    ]
    cleanup.remove_files(found)
    assert not any(p.exists() for p in found)
    assert (paths.cache / "private" / "done" / "path_map.json").exists()
    assert (paths.views / "running").exists() and (paths.cache / "checks" / CHECK).exists()


class Docker:
    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        self.calls.append(argv)
        if "label=com.docker.compose.project" in argv:
            out = "ibench-x-vampi:latest\nits-old-app:latest\nmine-app:1\n"
        elif argv[:2] == ["docker", "images"]:
            out = "insidia-bench-tools:abc\ninsidia-bench-tools:old\nitsuite-tools:188\nmine:1\n"
        else:
            out = ""
        return subprocess.CompletedProcess(argv, 0, out, "")


def test_leftover_images_are_the_suites_own_and_not_the_current_tools_image() -> None:
    docker = Docker()
    found = cleanup.leftover_images("insidia-bench-tools:abc", docker)
    assert found == [
        "ibench-x-vampi:latest",  # built for one run's compose project
        "its-old-app:latest",  # the same, from before the rename
        "insidia-bench-tools:old",
        "itsuite-tools:188",
    ]
    cleanup.remove_images(found, docker)
    assert docker.calls[-1] == ["docker", "rmi", *found]  # never -f: images in use stay


def test_clean_lists_first_and_removes_only_with_yes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import argparse

    from insidia_bench import cli
    from insidia_bench.catalog.load import Catalog

    monkeypatch.setenv("IBENCH_VIEWS_DIR", str(tmp_path / "views"))
    paths = SuitePaths(tmp_path / "suite")
    orphan = write(paths.cache, "private/gone/path_map.json", "{}").parent
    catalog = Catalog({}, {}, {}, {})
    listed = argparse.Namespace(images=False, yes=False)
    assert cli.cmd_clean(listed, catalog, paths) == 0
    assert f"would remove {orphan}" in capsys.readouterr().out and orphan.exists()
    assert cli.cmd_clean(argparse.Namespace(images=False, yes=True), catalog, paths) == 0
    assert not orphan.exists()
