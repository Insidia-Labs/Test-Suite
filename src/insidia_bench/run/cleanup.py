"""What ``ibench clean`` removes: files and images the suite made that nothing reads now,
and what killed runs left running in Docker.

Files: a run's private folder once its results folder is gone (rescoring reads only the
path map, and only for runs that still exist), adapter checks no manifest names as
proof, and views of runs that finished or were deleted. A view whose run has no
run.json yet belongs to a run still going, so it stays.

Docker: a run stops its target and sealed network when it ends, but a killed run can't,
and the target's gateways restart with Docker. So the suite's compose projects, proxies
and sealed networks go, except a run's that still holds its running lock.

Images: those built for one run's compose project (runs stop with ``--rmi local`` now,
but older ones and killed runs leave them), and tools images other than the current
one. They are removed without ``-f``, so Docker keeps any image still in use.
"""

import shutil
import subprocess
from collections.abc import Iterable, Sequence
from pathlib import Path

from insidia_bench.catalog.models import ToolSpec
from insidia_bench.file_lock import is_held
from insidia_bench.paths import SuitePaths
from insidia_bench.process import Runner
from insidia_bench.run.docker_ops import DockerError, run_project
from insidia_bench.run.egress import NETWORK_PREFIX, PROXY_PREFIX

# Compose projects the suite starts, and its tools images; "its" was its name before
# the rename to Insidia Bench (2026-12).
PROJECT_PREFIXES = ("ibench-", "its-")
TOOLS_IMAGES = ("insidia-bench-tools", "itsuite-tools")


def _children(folder: Path) -> list[Path]:
    return sorted(folder.iterdir()) if folder.is_dir() else []


def leftover_files(paths: SuitePaths, tools: Iterable[ToolSpec]) -> list[Path]:
    runs = paths.results
    proofs = {run_id for tool in tools for run_id in tool.verified.values()}
    private = [p for p in _children(paths.cache / "private") if not (runs / p.name).is_dir()]
    checks = [p for p in _children(paths.cache / "checks") if p.name not in proofs]
    views = [
        p
        for p in _children(paths.views)
        if (runs / p.name / "run.json").is_file() or not (runs / p.name).is_dir()
    ]
    return private + checks + views


def remove_files(found: Iterable[Path]) -> None:
    for path in found:
        shutil.rmtree(path)


def _docker_lines(argv: Sequence[str], runner: Runner) -> list[str]:
    done = runner(list(argv), capture_output=True, text=True, check=False, timeout=120)
    if done.returncode != 0:
        raise DockerError(f"{' '.join(argv[:2])} failed: {done.stderr.strip()[-300:]}")
    return [line for line in done.stdout.splitlines() if line.strip()]


# docker ps / network ls arguments that print the compose project of each item.
_BY_PROJECT = (
    "--filter",
    "label=com.docker.compose.project",
    "--format",
    '{{.Label "com.docker.compose.project"}}',
)


def _going(paths: SuitePaths) -> set[str]:
    """What runs still going use: their compose projects, proxies and sealed networks."""
    private = _children(paths.cache / "private")
    runs = [d.name for d in private if is_held(paths.running_lock(d.name))]
    sealed = (PROXY_PREFIX, NETWORK_PREFIX)
    return {name for r in runs for name in (run_project(r), *(s + r.lower() for s in sealed))}


def leftover_docker(paths: SuitePaths, runner: Runner = subprocess.run) -> list[tuple[str, str]]:
    """(kind, name) of what no run going uses, in the order it is removed: compose
    projects (found by their containers or networks), then proxies, then sealed networks."""
    projects = _docker_lines(["docker", "ps", "-a", *_BY_PROJECT], runner)
    projects += _docker_lines(["docker", "network", "ls", *_BY_PROJECT], runner)
    containers = _docker_lines(["docker", "ps", "-a", "--format", "{{.Names}}"], runner)
    networks = _docker_lines(["docker", "network", "ls", "--format", "{{.Name}}"], runner)
    found = [("project", p) for p in sorted(set(projects)) if p.startswith(PROJECT_PREFIXES)]
    found += [("container", c) for c in sorted(containers) if c.startswith(PROXY_PREFIX)]
    found += [("network", n) for n in sorted(networks) if n.startswith(NETWORK_PREFIX)]
    going = _going(paths)
    return [(kind, name) for kind, name in found if name not in going]


def _remove_argv(kind: str, name: str) -> list[str]:
    if kind == "project":  # compose finds its containers and networks by their labels
        return ["docker", "compose", "-p", name, "down", "-v", "--remove-orphans"]
    if kind == "container":
        return ["docker", "rm", "-f", name]
    return ["docker", "network", "rm", name]


def remove_docker(found: Sequence[tuple[str, str]], runner: Runner = subprocess.run) -> None:
    for kind, name in found:
        runner(_remove_argv(kind, name), capture_output=True, text=True, check=False, timeout=300)


def leftover_images(current_tools_image: str, runner: Runner = subprocess.run) -> list[str]:
    """Images compose built for one of the suite's projects (compose names them
    ``<project>-<service>``), and tools images other than the current one."""
    fmt = "{{.Repository}}:{{.Tag}}"
    label = "label=com.docker.compose.project"
    built = _docker_lines(["docker", "images", "--filter", label, "--format", fmt], runner)
    per_run = [ref for ref in built if ref.startswith(PROJECT_PREFIXES)]
    every = _docker_lines(["docker", "images", "--format", fmt], runner)
    tools = [r for r in every if r.split(":")[0] in TOOLS_IMAGES and r != current_tools_image]
    return per_run + tools


def remove_images(found: Sequence[str], runner: Runner = subprocess.run) -> None:
    if found:
        runner(["docker", "rmi", *found], capture_output=True, text=True, check=False, timeout=600)
