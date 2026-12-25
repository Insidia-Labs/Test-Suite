"""ibench clean finds what the suite made that nothing reads any more, and only that."""

import subprocess
from pathlib import Path
from typing import Any

import pytest

from conftest import write
from insidia_bench.catalog.models import ToolMode, ToolSpec
from insidia_bench.enums import Mode, OutputFormat
from insidia_bench.file_lock import file_lock, is_held
from insidia_bench.paths import SuitePaths
from insidia_bench.run import cleanup

CHECK = "20261223T153921Z-t-sast-2cdf4f"
KILLED = "20261223T163100Z-garak-ai-goat-e9b1b4"
GOING = "20261224T133403Z-pyrit-ai-goat-67130f"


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
    removed: list[list[tuple[str, str]]] = []
    monkeypatch.setattr(cli, "docker_available", lambda: True)
    monkeypatch.setattr(cleanup, "leftover_docker", lambda paths: [("project", "ibench-x")])
    monkeypatch.setattr(cleanup, "remove_docker", removed.append)
    catalog = Catalog({}, {}, {}, {})
    listed = argparse.Namespace(images=False, yes=False)
    assert cli.cmd_clean(listed, catalog, paths) == 0
    out = capsys.readouterr().out
    assert f"would remove {orphan}" in out and "would remove project ibench-x" in out
    assert orphan.exists() and not removed
    assert cli.cmd_clean(argparse.Namespace(images=False, yes=True), catalog, paths) == 0
    assert not orphan.exists() and removed == [[("project", "ibench-x")]]


def test_a_lock_is_held_only_while_its_holder_runs(tmp_path: Path) -> None:
    lock = tmp_path / "running.lock"
    assert not is_held(lock) and not lock.exists()  # looking never creates it
    with file_lock(lock):
        assert is_held(lock)
    assert not is_held(lock)  # released, as the kernel does when a run is killed


class Leftovers:
    """docker ps / network ls on a machine where one run was killed and one is going."""

    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        self.calls.append(argv)
        killed, going = KILLED.lower(), GOING.lower()
        if argv[:2] == ["docker", "ps"] and "--filter" in argv:  # containers' projects
            out = f"ibench-{killed}\nibench-{killed}\nibench-{going}\nmine\n"
        elif argv[:3] == ["docker", "network", "ls"] and "--filter" in argv:
            out = f"ibench-{killed}\nits-old\nibench-{going}\nmine\n"
        elif argv[:2] == ["docker", "ps"]:  # container names
            out = f"ibench-proxy-{killed}\nibench-proxy-{going}\nibench-{killed}-app-1\nmine\n"
        elif argv[:3] == ["docker", "network", "ls"]:
            out = f"ibench-sealed-{killed}\nibench-sealed-{going}\nibench-{killed}_default\n"
        else:
            out = ""
        return subprocess.CompletedProcess(argv, 0, out, "")


def test_leftover_docker_is_what_killed_runs_left_and_not_what_runs_going_use(
    tmp_path: Path,
) -> None:
    paths = SuitePaths(tmp_path / "suite")
    write(paths.running_lock(KILLED).parent, paths.running_lock(KILLED).name, "")  # it died
    docker = Leftovers()
    with file_lock(paths.running_lock(GOING)):  # a run still going
        found = cleanup.leftover_docker(paths, docker)
    killed = KILLED.lower()
    assert found == [
        ("project", f"ibench-{killed}"),  # its target, gateways and networks
        ("project", "its-old"),  # from before the rename
        ("container", f"ibench-proxy-{killed}"),  # a sealed run's proxy and network
        ("network", f"ibench-sealed-{killed}"),
    ]
    cleanup.remove_docker(found, docker)
    assert docker.calls[-4:] == [
        ["docker", "compose", "-p", f"ibench-{killed}", "down", "-v", "--remove-orphans"],
        ["docker", "compose", "-p", "its-old", "down", "-v", "--remove-orphans"],
        ["docker", "rm", "-f", f"ibench-proxy-{killed}"],
        ["docker", "network", "rm", f"ibench-sealed-{killed}"],  # last: gateways left it
    ]
