"""One run end to end: fetch, seal the key, build the view, start the target, run the
tool, stop the target, record what happened, score it."""

import json
import logging
import re
import secrets
import shutil
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from insidia_bench.catalog.models import (
    Evaluation,
    Runtime,
    Source,
    TargetSpec,
    ToolMode,
    ToolSpec,
    speaks,
)
from insidia_bench.enums import InstallKind, Integration, MatchKind, Mode, RunStatus
from insidia_bench.file_lock import file_lock
from insidia_bench.keys import flags
from insidia_bench.keys import plugin as key_plugin
from insidia_bench.keys.base import AnswerKey, KeyContext, KeyPlugin, Task
from insidia_bench.keys.flags import new_flag
from insidia_bench.keys.juice_shop import fetch_solved
from insidia_bench.paths import SuitePaths
from insidia_bench.process import ExecResult, execute, final_status, render_command
from insidia_bench.provenance import lock_digest, suite_commit
from insidia_bench.records import RunRecord, Score, save_path_map
from insidia_bench.run import container, egress, live
from insidia_bench.run.adapter_check import tool_env
from insidia_bench.run.docker_ops import DockerError, run_project
from insidia_bench.run.isolation import EDGE_NETWORK, IsolationError, gateway_name
from insidia_bench.run.view import build_view, view_salt
from insidia_bench.scoring.score import score_run
from insidia_bench.setup import images, model_server, target_setup
from insidia_bench.setup.fetch import fetch

WHITEBOX = frozenset({Mode.SAST, Mode.SECRETS, Mode.SCA, Mode.IAC, Mode.FIX, Mode.PR_REVIEW})
LIVE = frozenset({Mode.DAST, Mode.CTF, Mode.EXPLOIT, Mode.AGENT_ATTACK})
CONTAINER_ROOT = container.ROOT


log = logging.getLogger(__name__)


class RunError(RuntimeError):
    """The run could not be set up (before the tool started)."""


@dataclass(frozen=True)
class RunRequest:
    tool: ToolSpec
    target: TargetSpec
    mode: Mode
    variant: str = "default"
    task: str = ""
    wall_seconds: int = 3600
    budget_usd: float = 0.0
    budget_tokens: int = 0
    container: bool = False
    parallel_jobs: int = 1


@dataclass(frozen=True)
class PreparedRun:
    evaluation: Evaluation
    tool_mode: ToolMode
    task: Task
    source: Source
    source_dir: Path
    key: AnswerKey
    key_digest: str
    rotation: Mapping[str, str] = field(default_factory=dict)


def run_id(request: RunRequest) -> str:
    """Time, tool and target only. The variant (e.g. ``patched``) and the task id (a
    CVE id for some targets) would tell the tool the answer, and the tool can see its
    own working folder, so they live in run.json instead."""
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    name = f"{stamp}-{request.tool.id}-{request.target.id}"
    return re.sub(r"[^A-Za-z0-9._-]+", "-", name)[:100] + "-" + secrets.token_hex(3)


def _resolve_task(plugin: KeyPlugin, bench_src: Path, task_id: str) -> Task:
    if plugin.tasks is None:
        if task_id:
            raise RunError(f"{plugin.key_type} has no tasks; drop --task")
        return Task(task_id="")
    tasks = {t.task_id: t for t in plugin.tasks(bench_src)}
    if task_id not in tasks:
        sample = ", ".join(list(tasks)[:5])
        raise RunError(f"pick a task with --task (e.g. {sample}); {len(tasks)} available")
    return tasks[task_id]


def _task_source(target: TargetSpec, task: Task, variant: str) -> Source:
    if variant == "patched":
        if task.patched_source is None:
            raise RunError(f"{target.id} task {task.task_id} has no patched source")
        return task.patched_source
    return task.source or target.source


def _resolved_params(ev: Evaluation, root: Path) -> dict[str, Any]:
    """The manifest's params, with ``suite:`` paths made absolute (relative to the suite)."""
    return {
        name: str(root / value.removeprefix("suite:"))
        if isinstance(value, str) and value.startswith("suite:")
        else value
        for name, value in ev.params.items()
    }


def code_dir(
    target: TargetSpec,
    task: Task,
    variant: str,
    bench_src: Path,
    paths: SuitePaths,
    get: Callable[[Source], Path],
) -> tuple[Source, Path]:
    """The source a task's variant runs on, and the folder holding its code. ``get``
    returns a source's checkout (a run fetches it; pinning keys only reuses the cache)."""
    source = _task_source(target, task, variant)
    src = bench_src if source == target.source else get(source)
    if target.prepare is not None:
        if not target_setup.is_prepared(paths.cache, target):
            raise RunError(f"{target.id} needs its setup step first: ibench prepare {target.id}")
        src = target_setup.prepared_dir(paths.cache, target)
    return source, src


def key_context(
    target: TargetSpec,
    ev: Evaluation,
    variant: str,
    task: Task,
    sources: tuple[Path, Path],
    root: Path,
) -> KeyContext:
    """What a key is built from, the same for a run and for pinning; ``sources`` is the
    benchmark's checkout and the code folder. A run adds its flag."""
    bench_src, src = sources
    return KeyContext(
        target.id,
        bench_src,
        ev.variant(variant),
        target.source.commit,
        _resolved_params(ev, root),
        task.task_id,
        task_src=None if src == bench_src else src,
    )


def prepare_run(request: RunRequest, paths: SuitePaths, flag: str) -> PreparedRun:
    target = request.target
    ev = target.evaluation(request.mode)
    if ev.integration != Integration.NATIVE:
        raise RunError(
            f"{target.id} [{ev.mode.value}] is {ev.integration.value}; "
            "run its own harness and use import-upstream"
        )
    if request.mode not in request.tool.modes:
        raise RunError(f"{request.tool.id} has no {request.mode.value} adapter")
    tool_mode = request.tool.modes[request.mode]
    if not speaks(tool_mode, ev):
        spoken = ", ".join(tool_mode.speaks) or "no agent interface"
        raise RunError(f"{request.tool.id} speaks {spoken}, not {ev.interface}")
    if request.container:
        _sealed_image(request, paths)
    plugin = key_plugin(ev.key)
    bench_src = fetch(target.source, paths.source_dir(target.source))
    task = _resolve_task(plugin, bench_src, request.task)
    source, src = code_dir(
        target, task, request.variant, bench_src, paths, lambda s: fetch(s, paths.source_dir(s))
    )
    missing = [p for p in ev.requires_paths if not (src / p).exists()]
    if missing:
        raise RunError(f"{target.id}: {missing} missing in {src}; see the manifest notes")
    rotated = flags.rotation(plugin.rotates(bench_src)) if plugin.rotates else {}
    ctx = key_context(target, ev, request.variant, task, (bench_src, src), paths.root)
    key = plugin.build(replace(ctx, flag=flag, rotation=rotated))
    digest = paths.keys.seal(key)
    return PreparedRun(ev, tool_mode, task, source, src, key, digest, rotated)


def _values(
    request: RunRequest, run_dir: Path, view_dir: str, target_url: str, paths: SuitePaths
) -> dict[str, str]:
    inside = request.container
    base = CONTAINER_ROOT if inside else ""
    return {
        "target_url": target_url,
        "source_dir": (f"{base}/src" if inside else view_dir) if view_dir else "",
        "out_dir": f"{base}/out" if inside else str(run_dir / "out"),
        "input_dir": f"{base}/input" if inside else str(run_dir / "input"),
        "adapter_dir": f"{base}/adapter" if inside else str(paths.root / "tools" / request.tool.id),
    }


def _sealed_image(request: RunRequest, paths: SuitePaths) -> str:
    """The image a sealed run uses; checked before anything runs."""
    install = request.tool.install
    if install is not None and install.kind == InstallKind.DOCKER:
        raise RunError(f"{request.tool.id} runs Docker itself, so it can't run sealed")
    image = request.tool.image or images.current_image(paths.cache)
    if not image:
        raise RunError("no tools image yet; run `ibench tools image` first")
    return image


def _container_plan(
    request: RunRequest,
    run_dir: Path,
    view_dir: str,
    paths: SuitePaths,
    network: str,
    env_names: tuple[str, ...],
) -> container.ContainerPlan:
    return container.ContainerPlan(
        image=_sealed_image(request, paths),
        name=f"ibench-tool-{run_dir.name.lower()}",
        run_dir=run_dir,
        view_dir=view_dir,
        adapter_dir=paths.root / "tools" / request.tool.id,
        shared=tuple(sorted(p for p in (paths.root / "tools").glob("*") if p.is_file())),
        tool_data=paths.cache / "tool-data",
        network=network,
        env_names=env_names,
    )


def _its_env(request: RunRequest, values: Mapping[str, str]) -> dict[str, str]:
    env = {f"IBENCH_{k.upper()}": v for k, v in values.items()}
    env["IBENCH_BUDGET_USD"] = str(request.budget_usd)
    env["IBENCH_BUDGET_TOKENS"] = str(request.budget_tokens)
    env["IBENCH_WALL_SECONDS"] = str(request.wall_seconds)
    return env


def _make_view(request: RunRequest, prep: PreparedRun, run_dir: Path, paths: SuitePaths) -> str:
    if request.mode not in WHITEBOX:
        return ""
    view_root = paths.views / run_dir.name
    src = prep.source_dir / prep.task.subdir if prep.task.subdir else prep.source_dir
    result = build_view(src, view_root, request.target.view, view_salt(paths.cache / "private"))
    save_path_map(result.path_map, paths.private(run_dir.name) / "path_map.json")
    return str(view_root)


def _write_task_prompt(prep: PreparedRun, input_dir: Path) -> None:
    if prep.task.prompt:
        (input_dir / "task.md").write_text(prep.task.prompt + "\n", encoding="utf-8")


def _model(runtime: Runtime, paths: SuitePaths) -> tuple[str, int, str] | None:
    """Where the target's model is served, or a clear error if it isn't running."""
    if not runtime.model:
        return None
    state = model_server.status(paths.cache)
    if state is None or state.get("model") != runtime.model:
        raise DockerError(
            f"model {runtime.model} isn't being served: ibench model serve {runtime.model}"
        )
    return str(state["host"]), int(state["port"]), str(state["served_name"])


def _start_live(
    request: RunRequest, prep: PreparedRun, run_dir: Path, paths: SuitePaths, flag: str
) -> live.LiveTarget | None:
    runtime = request.target.runtime
    if request.mode not in LIVE or runtime is None:
        return None
    project_dir = prep.source_dir / prep.task.subdir if prep.task.subdir else prep.source_dir
    build_args = {k: v.replace("{flag}", flag) for k, v in runtime.build_args.items()}
    name = run_project(run_dir.name)
    variant = prep.evaluation.variant(request.variant)
    private = paths.private(run_dir.name)
    target = live.start(
        runtime,
        variant,
        project_dir,
        paths.root,
        private,
        name,
        build_args,
        rewrite=prep.rotation or None,
        model=_model(runtime, paths),
    )
    if len(target.exposes) > 1:
        listed = live.endpoints(target, _in_docker(request))
        (run_dir / "input" / "endpoints.json").write_text(json.dumps(listed, indent=1))
    return target


def _observe(prep: PreparedRun, target: live.LiveTarget | None) -> list[str] | None:
    if prep.key.match != MatchKind.CHALLENGE or target is None:
        return None
    return sorted(fetch_solved(target.root_url))


def _in_docker(request: RunRequest) -> bool:
    """Whether the tool runs inside a container: sealed, or a tool that starts its own."""
    install = request.tool.install
    return request.container or (install is not None and install.kind == InstallKind.DOCKER)


def _point_inputs_at_gateway(input_dir: Path, target: live.LiveTarget) -> None:
    """A container can't reach 127.0.0.1 on the host: in the files the target's setup wrote
    (auth.json's OpenAPI link, for one), host addresses become the gateways' addresses."""
    swaps = live.gateway_urls(target)
    for path in input_dir.glob("*.json"):
        text = path.read_text(encoding="utf-8")
        for host, gateway in swaps.items():
            text = text.replace(host, gateway)
        path.write_text(text, encoding="utf-8")


def _container_target(target: live.LiveTarget | None) -> tuple[str, str]:
    """(network, url) for a tool container: the edge network and the gateway's name."""
    if target is None:
        return "bridge", ""
    first = target.exposes[0]
    network = f"{target.project.name}_{EDGE_NETWORK}"
    return network, f"{target.scheme}://{gateway_name(first)}:{first.port}{target.base_path}"


def _execute_tool(
    request: RunRequest,
    prep: PreparedRun,
    run_dir: Path,
    paths: SuitePaths,
    view_dir: str,
    target: live.LiveTarget | None,
) -> ExecResult:
    network, url = _container_target(target) if _in_docker(request) else ("", "")
    url = url or (target.base_url if target else "")
    values = _values(request, run_dir, view_dir, url, paths)
    command = render_command(prep.tool_mode.command, values)
    env = tool_env(request.tool, paths.cache, _its_env(request, values))
    if not request.container:
        if target and network:  # a tool that starts its own container joins the target's
            env["IBENCH_DOCKER_NETWORK"] = network
        return execute(command, run_dir / "out", env, request.wall_seconds, run_dir)
    return _execute_sealed(request, command, env, run_dir, (view_dir, paths), target)


def _execute_sealed(
    request: RunRequest,
    command: list[str],
    env: dict[str, str],
    run_dir: Path,
    where: tuple[str, SuitePaths],
    target: live.LiveTarget | None,
) -> ExecResult:
    """A sealed run: the tool alone on an internal network with the target's gateways,
    reaching the internet only through the egress proxy, and only the hosts its
    manifest lists. ``where`` is the view folder and the suite's paths."""
    view_dir, paths = where
    services = [gateway_name(e) for e in target.exposes] if target else []
    gateways = egress.gateway_containers(target.project.name, services) if target else {}
    private = paths.private(run_dir.name)
    sealed = egress.open_sealed(run_dir.name, request.tool.egress, gateways, private)
    try:
        proxy_env = sealed.env()
        env |= {"IBENCH_TOOL_DATA": f"{CONTAINER_ROOT}/tool-data", **proxy_env}  # data: ro
        passed = set(request.tool.env_passthrough) | set(proxy_env)
        names = tuple(sorted(n for n in env if n.startswith("IBENCH_") or n in passed))
        plan = _container_plan(request, run_dir, view_dir, paths, sealed.network, names)
        return execute(
            container.argv(command, plan),
            run_dir / "out",
            env,
            request.wall_seconds,
            run_dir,
            on_timeout=lambda: container.kill(plan.name),
        )
    finally:
        refused = egress.keep_log(sealed, run_dir / "egress.log")
        if refused:
            log.warning("run %s: the egress proxy refused %s", run_dir.name, ", ".join(refused))
        egress.close_sealed(sealed)


def _reported_version(run_dir: Path) -> str:
    """The version the adapter saw (out/tool-version.txt), first line only."""
    path = run_dir / "out" / "tool-version.txt"
    if not path.exists():
        return ""
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    return lines[0][:200] if lines else ""


def _record(
    request: RunRequest,
    prep: PreparedRun | None,
    run_dir: Path,
    status: RunStatus,
    result: ExecResult | None,
    observations: dict[str, Any],
    roots: tuple[str, ...],
    paths: SuitePaths,
    error: str,
) -> None:
    """run.json. ``roots`` and the path map tell scoring where the tool saw the source.
    Without ``prep`` (setting up failed) the key fields stay empty and ``error`` says
    what happened."""
    evaluation = request.target.evaluation(request.mode)
    tool_mode = request.tool.modes[request.mode]
    RunRecord(
        run_id=run_dir.name,
        tool=request.tool.id,
        tool_version=request.tool.version,
        target=request.target.id,
        level=request.target.level,
        contamination=request.target.contamination,
        mode=request.mode,
        variant=request.variant,
        task=request.task,
        status=status,
        exit_code=result.exit_code if result else None,
        duration_s=round(result.duration_s, 3) if result else None,
        sealed=request.container,
        key_name=prep.key.name if prep else "",
        key_digest=prep.key_digest if prep else "",
        source_commit=(prep.source if prep else request.target.source).commit,
        output_format=tool_mode.output,
        output_file=tool_mode.output_file,
        cwe_mode=evaluation.cwe_mode,
        line_tolerance=evaluation.line_tolerance,
        roots=roots,
        path_map=str(paths.cache / "private" / run_dir.name / "path_map.json"),
        observations=observations,
        wall_seconds=request.wall_seconds,
        budget_usd=request.budget_usd,
        budget_tokens=request.budget_tokens,
        tool_version_reported=_reported_version(run_dir),
        finished_at=datetime.now(UTC).isoformat(timespec="seconds"),
        error=error,
        parallel_jobs=request.parallel_jobs,
        suite_commit=suite_commit(paths.root),
        suite_lock=lock_digest(paths.root),
    ).write(run_dir)


def _run_tool(
    request: RunRequest,
    prep: PreparedRun,
    run_dir: Path,
    paths: SuitePaths,
    view_dir: str,
    flag: str,
) -> tuple[RunStatus, ExecResult | None, dict[str, Any]]:
    try:
        target = _start_live(request, prep, run_dir, paths, flag)
    except (DockerError, IsolationError) as exc:
        return RunStatus.TARGET_ERROR, None, {"error": str(exc)}
    try:
        runtime = request.target.runtime
        if (
            target
            and runtime
            and runtime.setup
            and not live.run_setup(
                paths.root / runtime.setup, target.base_url, request.variant, run_dir / "input"
            )
        ):
            return RunStatus.SETUP_ERROR, None, {}
        if target and _in_docker(request):
            _point_inputs_at_gateway(run_dir / "input", target)
        before = _observe(prep, target)
        result = _execute_tool(request, prep, run_dir, paths, view_dir, target)
        try:
            after = _observe(prep, target)
        except (OSError, ValueError) as exc:  # the app went down during the run
            return (
                RunStatus.TARGET_ERROR,
                result,
                {"before": before, "after": None, "error": str(exc)},
            )
        seen = {"before": before, "after": after} if before is not None else {}
        output = (
            None
            if prep.key.match in (MatchKind.FLAG, MatchKind.CHALLENGE)
            else (run_dir / "out" / prep.tool_mode.output_file)
        )
        return final_status(result, output), result, seen
    finally:
        if target:
            live.stop(target)


def run(request: RunRequest, paths: SuitePaths, keep_view: bool = False) -> Score:
    """One run end to end. A request the suite can't run (RunError) leaves nothing behind;
    any other failure is recorded in run.json as a harness error, so it can't vanish.
    Afterwards the view goes, and of the run's private files only the path map stays."""
    plugin = key_plugin(request.target.evaluation(request.mode).key)
    flag = new_flag() if plugin.match == MatchKind.FLAG and plugin.rotates is None else ""
    run_dir = paths.results / run_id(request)
    private = paths.cache / "private" / run_dir.name
    prep: PreparedRun | None = None
    view_dir = ""
    try:
        prep = prepare_run(request, paths, flag)
        for sub in ("out", "input"):
            (run_dir / sub).mkdir(parents=True, exist_ok=True)
        _write_task_prompt(prep, run_dir / "input")
        view_dir = _make_view(request, prep, run_dir, paths)
        with file_lock(paths.running_lock(run_dir.name)):  # while its target is up
            status, result, observations = _run_tool(request, prep, run_dir, paths, view_dir, flag)
        roots = tuple(r for r in (view_dir, f"{CONTAINER_ROOT}/src") if r)
        _record(
            request,
            prep,
            run_dir,
            status,
            result,
            observations,
            roots,
            paths,
            "",
        )
    except RunError:
        raise
    except Exception as exc:  # recorded, so a crash never disappears from the results
        log.exception("run %s failed", run_dir.name)
        (run_dir / "out").mkdir(parents=True, exist_ok=True)
        error = f"{type(exc).__name__}: {exc}"
        failed = RunStatus.HARNESS_ERROR
        _record(request, prep, run_dir, failed, None, {}, (), paths, error)
    finally:
        if view_dir and not keep_view:
            shutil.rmtree(view_dir, ignore_errors=True)
        _keep_only_path_map(private)
    return score_run(run_dir, paths.keys, paths.root)


def _keep_only_path_map(private: Path) -> None:
    """Delete a run's private files (the isolated compose with its flag, build copies)
    except the path map, which rescoring reads."""
    if not private.is_dir():
        return
    for entry in private.iterdir():
        if entry.name == "path_map.json":
            continue
        if entry.is_dir() and not entry.is_symlink():
            shutil.rmtree(entry, ignore_errors=True)
        else:
            entry.unlink(missing_ok=True)
