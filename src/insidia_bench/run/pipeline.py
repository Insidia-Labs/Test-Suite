"""One run end to end: fetch, seal the key, build the view, start the target, run the
tool, stop the target, record what happened, score it."""

import json
import re
import secrets
import shutil
from collections.abc import Mapping
from dataclasses import dataclass, field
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
)
from insidia_bench.enums import InstallKind, Integration, MatchKind, Mode, RunStatus
from insidia_bench.keys import flags
from insidia_bench.keys import plugin as key_plugin
from insidia_bench.keys.base import AnswerKey, KeyContext, KeyPlugin, Task
from insidia_bench.keys.flags import new_flag
from insidia_bench.keys.juice_shop import fetch_solved
from insidia_bench.paths import SuitePaths
from insidia_bench.process import ExecResult, execute, final_status, render_command
from insidia_bench.records import RunRecord, Score, save_path_map
from insidia_bench.run import container, live
from insidia_bench.run.adapter_check import tool_env
from insidia_bench.run.docker_ops import DockerError
from insidia_bench.run.isolation import EDGE_NETWORK, IsolationError, gateway_name
from insidia_bench.run.view import build_view, view_salt
from insidia_bench.scoring.score import score_run
from insidia_bench.setup import images, model_server, target_setup
from insidia_bench.setup.fetch import fetch

WHITEBOX = frozenset({Mode.SAST, Mode.SECRETS, Mode.SCA, Mode.IAC, Mode.FIX, Mode.PR_REVIEW})
LIVE = frozenset({Mode.DAST, Mode.CTF, Mode.EXPLOIT, Mode.AGENT_ATTACK})
CONTAINER_ROOT = container.ROOT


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
    plugin = key_plugin(ev.key)
    bench_src = fetch(target.source, paths.source_dir(target.source))
    task = _resolve_task(plugin, bench_src, request.task)
    source = _task_source(target, task, request.variant)
    src = bench_src if source == target.source else fetch(source, paths.source_dir(source))
    if target.prepare is not None:
        if not target_setup.is_prepared(paths.cache, target):
            raise RunError(f"{target.id} needs its setup step first: ibench prepare {target.id}")
        src = target_setup.prepared_dir(paths.cache, target)
    missing = [p for p in ev.requires_paths if not (src / p).exists()]
    if missing:
        raise RunError(f"{target.id}: {missing} missing in {src}; see the manifest notes")
    rotated = flags.rotation(plugin.rotates(bench_src)) if plugin.rotates else {}
    ctx = KeyContext(
        target.id,
        bench_src,
        ev.variant(request.variant),
        target.source.commit,
        _resolved_params(ev, paths.root),
        task.task_id,
        task_src=None if src == bench_src else src,
        flag=flag,
        rotation=rotated,
    )
    key = plugin.build(ctx)
    digest = paths.keys.seal(key)
    tool_mode = request.tool.modes[request.mode]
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


def _container_plan(
    request: RunRequest,
    run_dir: Path,
    view_dir: str,
    paths: SuitePaths,
    network: str,
    env_names: tuple[str, ...],
) -> container.ContainerPlan:
    install = request.tool.install
    if install is not None and install.kind == InstallKind.DOCKER:
        raise RunError(f"{request.tool.id} runs Docker itself, so it can't run sealed")
    image = request.tool.image or images.current_image(paths.cache)
    if not image:
        raise RunError("no tools image yet; run `ibench tools image` first")
    return container.ContainerPlan(
        image=image,
        name=f"ibench-tool-{run_dir.name.lower()}",
        run_dir=run_dir,
        view_dir=view_dir,
        adapter_dir=paths.root / "tools" / request.tool.id,
        common_sh=paths.root / "tools" / "common.sh",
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
    name = "ibench-" + re.sub(r"[^a-z0-9]+", "-", run_dir.name.lower())[-40:].strip("-")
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
        listed = live.endpoints(target, request.container)
        (run_dir / "input" / "endpoints.json").write_text(json.dumps(listed, indent=1))
    return target


def _observe(prep: PreparedRun, target: live.LiveTarget | None) -> list[str] | None:
    if prep.key.match != MatchKind.CHALLENGE or target is None:
        return None
    return sorted(fetch_solved(target.root_url))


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
    network, url = _container_target(target) if request.container else ("", "")
    url = url or (target.base_url if target else "")
    values = _values(request, run_dir, view_dir, url, paths)
    command = render_command(prep.tool_mode.command, values)
    env = tool_env(request.tool, paths.cache, _its_env(request, values))
    if not request.container:
        return execute(command, run_dir / "out", env, request.wall_seconds, run_dir)
    names = tuple(
        sorted(n for n in env if n.startswith("IBENCH_") or n in request.tool.env_passthrough)
    )
    plan = _container_plan(request, run_dir, view_dir, paths, network, names)
    return execute(
        container.argv(command, plan),
        run_dir / "out",
        env,
        request.wall_seconds,
        run_dir,
        on_timeout=lambda: container.kill(plan.name),
    )


def _reported_version(run_dir: Path) -> str:
    """The version the adapter saw (out/tool-version.txt), first line only."""
    path = run_dir / "out" / "tool-version.txt"
    if not path.exists():
        return ""
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    return lines[0][:200] if lines else ""


def _record(
    request: RunRequest,
    prep: PreparedRun,
    run_dir: Path,
    status: RunStatus,
    result: ExecResult | None,
    observations: dict[str, Any],
    roots: tuple[str, ...],
    path_map: Path,
) -> None:
    """run.json. ``roots`` and ``path_map`` tell scoring where the tool saw the source."""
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
        key_name=prep.key.name,
        key_digest=prep.key_digest,
        source_commit=prep.source.commit,
        output_format=prep.tool_mode.output,
        output_file=prep.tool_mode.output_file,
        cwe_mode=prep.evaluation.cwe_mode,
        line_tolerance=prep.evaluation.line_tolerance,
        roots=roots,
        path_map=str(path_map),
        observations=observations,
        wall_seconds=request.wall_seconds,
        budget_usd=request.budget_usd,
        budget_tokens=request.budget_tokens,
        tool_version_reported=_reported_version(run_dir),
        finished_at=datetime.now(UTC).isoformat(timespec="seconds"),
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
    plugin = key_plugin(request.target.evaluation(request.mode).key)
    flag = new_flag() if plugin.match == MatchKind.FLAG and plugin.rotates is None else ""
    prep = prepare_run(request, paths, flag)
    run_dir = paths.results / run_id(request)
    for sub in ("out", "input"):
        (run_dir / sub).mkdir(parents=True, exist_ok=True)
    _write_task_prompt(prep, run_dir / "input")
    view_dir = _make_view(request, prep, run_dir, paths)
    status, result, observations = _run_tool(request, prep, run_dir, paths, view_dir, flag)
    roots = tuple(r for r in (view_dir, f"{CONTAINER_ROOT}/src") if r)
    path_map = paths.private(run_dir.name) / "path_map.json"
    _record(request, prep, run_dir, status, result, observations, roots, path_map)
    score = score_run(run_dir, paths.keys, paths.root)
    if view_dir and not keep_view:
        shutil.rmtree(view_dir, ignore_errors=True)
    return score
