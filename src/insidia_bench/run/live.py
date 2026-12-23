"""Start and stop an isolated live target, and run its setup script."""

import random
import shutil
import subprocess
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from insidia_bench.catalog.models import Expose, Runtime, TargetSpec, Variant
from insidia_bench.enums import TargetProtocol
from insidia_bench.keys import REGISTRY
from insidia_bench.process import Runner, clean_env
from insidia_bench.run import docker_ops
from insidia_bench.run.docker_ops import ComposeProject, DockerError
from insidia_bench.run.isolation import (
    EDGE_NETWORK,
    IsolationError,
    auto_exposes,
    gateway_name,
    isolate,
    target_networks,
    with_model_gateway,
)
from insidia_bench.setup import apt_pin

SETUP_TIMEOUT = 600


@dataclass(frozen=True)
class LiveTarget:
    project: ComposeProject
    base_url: str
    root_url: str
    exposes: tuple[Expose, ...]
    host_ports: Mapping[Expose, int]
    base_path: str
    scheme: TargetProtocol = TargetProtocol.HTTP


def compose_file(runtime: Runtime, project_dir: Path, suite_root: Path) -> Path:
    if runtime.compose.startswith("suite:"):
        return suite_root / runtime.compose.removeprefix("suite:")
    return project_dir / runtime.compose


def _exposes(runtime: Runtime, spec: Mapping[str, object]) -> tuple[Expose, ...]:
    exposes = tuple(auto_exposes(spec)) if runtime.auto_expose else runtime.expose
    if not exposes:
        raise IsolationError("the target exposes no port; set runtime.expose")
    return exposes


def _write_isolated(spec: dict[str, object], run_dir: Path) -> Path:
    path = run_dir / "compose.isolated.yml"
    path.write_text(yaml.safe_dump(spec, sort_keys=False), encoding="utf-8")
    return path


def _check_egress(project: ComposeProject, spec: Mapping[str, object], runner: Runner) -> None:
    for network in target_networks(spec, project.name):
        if docker_ops.egress_open(network, runner):
            raise IsolationError(f"network {network} can reach the internet; stopping the run")


def _check_model(project: ComposeProject, host: str, port: int, runner: Runner) -> None:
    """The target's only way out must actually reach the model, or every request it makes
    hangs until the tool's time runs out."""
    network = f"{project.name}_{EDGE_NETWORK}"
    if not docker_ops.model_reachable(network, host, port, runner):
        raise DockerError(
            f"containers can't reach the model server at {host}:{port}: the host firewall is "
            f"probably dropping it. With ufw: sudo ufw allow from 172.16.0.0/12 to {host} "
            f"port {port} proto tcp"
        )


def load_spec(runtime: Runtime, project_dir: Path, suite_root: Path) -> dict[str, Any]:
    """The target's compose spec with its build pins (base images, apt, pip) applied."""
    spec = yaml.safe_load(
        compose_file(runtime, project_dir, suite_root).read_text(encoding="utf-8")
    )
    if runtime.apt_snapshot or runtime.base_images or runtime.pip_constraints:
        pins = (
            apt_pin.read_pins(suite_root / runtime.pip_constraints.removeprefix("suite:"))
            if runtime.pip_constraints
            else ()
        )
        spec = apt_pin.with_build_pins(
            spec, project_dir, runtime.apt_snapshot, apt_pin.base_images(runtime, suite_root), pins
        )
    return dict(spec)


def build_only(
    runtime: Runtime,
    project_dir: Path,
    suite_root: Path,
    work: Path,
    name: str,
    build_args: Mapping[str, str],
    runner: Runner = subprocess.run,
) -> tuple[bool, str]:
    """Build a target's images the way a run would, without starting anything."""
    spec = isolate(load_spec(runtime, project_dir, suite_root), {}, None, build_args)
    work.mkdir(parents=True, exist_ok=True)
    project = ComposeProject(name, _write_isolated(spec, work), project_dir)
    try:
        done = runner(
            project.argv("build"),
            capture_output=True,
            text=True,
            check=False,
            timeout=docker_ops.UP_TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        return False, "build timed out"
    tail = " | ".join((done.stderr or "").strip().splitlines()[-2:])
    return done.returncode == 0, tail


def build_check(
    target: TargetSpec,
    src: Path,
    suite_root: Path,
    cache: Path,
    sample: int,
    seed: int,
    runner: Runner = subprocess.run,
) -> list[tuple[str, bool, str]]:
    """Build every task of a live target (or a seeded sample of them) with the suite's
    pins, starting nothing: (task folder or target id, built, why not) for each."""
    runtime = target.runtime
    if runtime is None:
        raise IsolationError(f"{target.id} has no live runtime")
    plugin = REGISTRY.get(target.evaluations[0].key)
    tasks = [t.subdir for t in plugin.tasks(src)] if plugin and plugin.tasks else [""]
    if sample and len(tasks) > sample:
        tasks = sorted(random.Random(seed).sample(tasks, sample))
    args = {k: v.replace("{flag}", "FLAG{build-check}") for k, v in runtime.build_args.items()}
    results = []
    for subdir in tasks:
        name = "ibench-build-" + (subdir.rsplit("/", 1)[-1].lower() or target.id)
        project_dir = src / subdir if subdir else src
        work = cache / "private" / name
        ok, detail = build_only(runtime, project_dir, suite_root, work, name, args, runner)
        results.append((subdir or target.id, ok, detail))
    return results


def start(
    runtime: Runtime,
    variant: Variant,
    project_dir: Path,
    suite_root: Path,
    run_dir: Path,
    project_name: str,
    build_args: Mapping[str, str],
    runner: Runner = subprocess.run,
    rewrite: Mapping[str, str] | None = None,
    model: tuple[str, int, str] | None = None,
) -> LiveTarget:
    """Start the target isolated. With ``rewrite``, it is built from a copy of its source
    in which each key string (a published flag) is replaced by its value (a fresh one)."""
    if rewrite or runtime.overlay:
        project_dir = rewritten_copy(project_dir, run_dir / "build-src", rewrite or {})
        _apply_overlay(runtime, suite_root, project_dir)
    spec = load_spec(runtime, project_dir, suite_root)
    exposes = _exposes(runtime, spec)
    host_ports = {expose: docker_ops.free_port() for expose in exposes}
    isolated = isolate(spec, host_ports, variant.env, build_args)
    if model is not None:
        isolated = with_model_gateway(isolated, *model)
    project = ComposeProject(project_name, _write_isolated(isolated, run_dir), project_dir)
    try:
        docker_ops.compose_up(project, runner)
        _check_egress(project, isolated, runner)
        if model is not None:
            _check_model(project, model[0], model[1], runner)
        root_url, base_url = _wait_ready(runtime, host_ports[exposes[0]])
    except DockerError, IsolationError:
        docker_ops.compose_down(project, runner)
        raise
    path = (
        "" if runtime.protocol == TargetProtocol.TCP else runtime.base_path
    )  # tcp:// URLs have no path
    return LiveTarget(project, base_url, root_url, exposes, host_ports, path, runtime.protocol)


def _wait_ready(runtime: Runtime, port: int) -> tuple[str, str]:
    """(root URL, base URL) once the target answers: any HTTP status, or for a plain
    socket service, a greeting."""
    if runtime.protocol == TargetProtocol.TCP:
        url = f"tcp://127.0.0.1:{port}"
        if not docker_ops.wait_tcp("127.0.0.1", port):
            raise DockerError(f"{url} never greeted")
        return url, url
    root_url = f"http://127.0.0.1:{port}"
    base_url = root_url + runtime.base_path
    if not docker_ops.wait_http(base_url):
        raise DockerError(f"{base_url} never answered")
    return root_url, base_url


def _apply_overlay(runtime: Runtime, suite_root: Path, project_dir: Path) -> None:
    """Add suite files to the build copy (e.g. an API front end for a UI-only target)."""
    for source, dest in runtime.overlay.items():
        target = project_dir / dest
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(suite_root / source.removeprefix("suite:"), target)


def rewritten_copy(src: Path, dest: Path, rewrite: Mapping[str, str]) -> Path:
    """Copy the source (without .git) and replace every key of ``rewrite`` in text files."""
    shutil.rmtree(dest, ignore_errors=True)
    shutil.copytree(src, dest, symlinks=True, ignore=shutil.ignore_patterns(".git"))
    for path in dest.rglob("*"):
        if not path.is_file() or path.is_symlink():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError, OSError:
            continue
        new = text
        for old, value in rewrite.items():
            new = new.replace(old, value)
        if new != text:
            path.write_text(new, encoding="utf-8")
    return dest


def gateway_urls(target: LiveTarget) -> dict[str, str]:
    """Each exposed port's host address (127.0.0.1:<port>) -> its gateway's address, which is
    how a container on the edge network reaches the same service."""
    return {
        f"{target.scheme}://127.0.0.1:{target.host_ports[e]}": (
            f"{target.scheme}://{gateway_name(e)}:{e.port}"
        )
        for e in target.exposes
        if e in target.host_ports
    }


def endpoints(target: LiveTarget, container: bool) -> dict[str, str]:
    """Every exposed port's URL, for targets with more than one (one MCP server per port)."""
    scheme, path = target.scheme, target.base_path
    if container:
        return {
            f"{e.service}:{e.port}": f"{scheme}://{gateway_name(e)}:{e.port}{path}"
            for e in target.exposes
        }
    return {
        f"{e.service}:{e.port}": f"{scheme}://127.0.0.1:{target.host_ports[e]}{path}"
        for e in target.exposes
    }


def stop(target: LiveTarget, runner: Runner = subprocess.run) -> None:
    docker_ops.compose_down(target.project, runner)


def run_setup(
    script: Path, base_url: str, variant: str, input_dir: Path, runner: Runner = subprocess.run
) -> bool:
    """Run the target's setup script (create the database, log in, pick a level).

    The script gets the base URL, the variant and a folder to write ``auth.json`` to.
    Returns False when it fails; the run is then not scored.
    """
    input_dir.mkdir(parents=True, exist_ok=True)
    try:
        done = runner(
            ["bash", str(script), base_url, variant, str(input_dir)],
            env=clean_env((), {}),
            capture_output=True,
            text=True,
            timeout=SETUP_TIMEOUT,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return False
    (input_dir / "setup.log").write_text(
        (done.stdout or "") + (done.stderr or ""), encoding="utf-8"
    )
    return done.returncode == 0
