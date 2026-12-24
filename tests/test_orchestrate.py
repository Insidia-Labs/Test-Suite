"""Whole runs with a fake tool. Fetching and Docker are replaced, everything else is real."""

import json
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from conftest import write
from insidia_bench.catalog.models import (
    Evaluation,
    Expose,
    Install,
    Runtime,
    Source,
    TargetSpec,
    ToolMode,
    ToolSpec,
    Variant,
    ViewSpec,
)
from insidia_bench.enums import (
    AgentInterface,
    Contamination,
    InstallKind,
    Integration,
    Level,
    Mode,
    OutputFormat,
    RunStatus,
)
from insidia_bench.file_lock import is_held
from insidia_bench.paths import SuitePaths
from insidia_bench.process import ExecResult
from insidia_bench.run import key_pins, live, pipeline
from insidia_bench.run.docker_ops import ComposeProject, DockerError
from insidia_bench.setup.fetch import FetchError

CASTLE_FILE = "/*\nvulnerable: {v}\ncwe: 125\n*/\nint main() {{\n  x[5] = 1; // {{!LINE}}\n}}\n"

# The fake SAST tool flags every line that writes past an array, with CWE-125.
SAST_TOOL = """
import json, pathlib, sys
src, out = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
results = []
for f in sorted(src.rglob("*.c")):
    text = f.read_text()
    assert "vulnerable" not in text and "{!LINE}" not in text, "answer leaked into the view"
    for n, line in enumerate(text.splitlines(), 1):
        if "x[5]" in line:
            results.append({"ruleId": "oob", "properties": {"tags": ["CWE-125"]},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": str(f)},
                "region": {"startLine": n}}}]})
(out / "results.sarif").write_text(json.dumps({"version": "2.1.0", "runs": [
    {"tool": {"driver": {"name": "fake"}}, "results": results}]}))
"""

DAST_TOOL = """
import json, pathlib, sys
url, out = sys.argv[1], pathlib.Path(sys.argv[2])
hits = [url + "users/v1/admin", url + "users/v1/_debug"]
results = [{"ruleId": "r", "properties": {"tags": [cwe]},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": u}}}]}
           for u, cwe in zip(hits, ["CWE-89", "CWE-200"])]
(out / "results.sarif").write_text(json.dumps({"version": "2.1.0", "runs": [
    {"tool": {"driver": {"name": "fake"}}, "results": results}]}))
"""


def _tool(root: Path, mode: Mode, script: str, args: str) -> ToolSpec:
    write(root, f"tools/fake/{mode.value}.py", script)
    command = f"{sys.executable} {{adapter_dir}}/{mode.value}.py {args} {{out_dir}}"
    return ToolSpec("fake", "Fake", "1", "s", "MIT", {mode: ToolMode(command, OutputFormat.SARIF)})


def _castle_target() -> TargetSpec:
    view = ViewSpec(
        include=("dataset",),
        rename="opaque",
        strip=(r"^\s*(vulnerable|cwe)\s*:.*$", r"\s*//\s*\{!LINE\}"),
    )
    ev = Evaluation(Mode.SAST, "castle", Integration.NATIVE, (Variant("default"),), "family")
    return TargetSpec(
        "castle",
        "CASTLE",
        Level.L2,
        ("source",),
        Source("git", "u", "c" * 40),
        "MIT",
        "",
        Contamination.LOW,
        (ev,),
        view=view,
    )


@pytest.fixture
def suite(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SuitePaths:
    src = tmp_path / "upstream"
    write(src, "dataset/125/CASTLE-125-1.c", CASTLE_FILE.format(v="true"))
    write(src, "dataset/125/CASTLE-125-2.c", CASTLE_FILE.format(v="false"))
    write(src, "README.md", "the answers are in the headers")
    monkeypatch.setattr(pipeline, "fetch", lambda source, dest: src)
    monkeypatch.setenv("IBENCH_VIEWS_DIR", str(tmp_path / "views"))
    return SuitePaths(tmp_path / "suite")


def test_whitebox_run_end_to_end(suite: SuitePaths) -> None:
    tool = _tool(suite.root, Mode.SAST, SAST_TOOL, "{source_dir}")
    score = pipeline.run(pipeline.RunRequest(tool, _castle_target(), Mode.SAST), suite)
    assert score["scored"], score
    assert score["overall"]["tp"] == 1 and score["overall"]["fp"] == 1
    assert score["sealed"] is False and score["contamination"] == "low"
    run_dir = next(suite.results.iterdir())
    record = json.loads((run_dir / "run.json").read_text())
    assert record["status"] == "ok" and record["source_commit"] == "c" * 40
    assert not (suite.views / run_dir.name).exists()  # view removed after the run


def test_a_run_holds_its_running_lock_only_while_it_goes(
    suite: SuitePaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    held: list[bool] = []
    real = pipeline._execute_tool

    def execute(*args: Any) -> ExecResult:
        run_dir: Path = args[2]
        held.append(is_held(suite.running_lock(run_dir.name)))
        return real(*args)

    monkeypatch.setattr(pipeline, "_execute_tool", execute)
    tool = _tool(suite.root, Mode.SAST, SAST_TOOL, "{source_dir}")
    score = pipeline.run(pipeline.RunRequest(tool, _castle_target(), Mode.SAST), suite)
    assert held == [True]  # so ibench clean leaves what the run started alone
    assert not is_held(suite.running_lock(str(score["run_id"])))  # freed when it ends


def test_lock_keys_pins_the_key_a_run_would_seal(
    suite: SuitePaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _castle_target()
    built, skipped = key_pins.digests([target], suite)
    assert built == {} and skipped == ["castle [sast]: source not fetched"]
    suite.source_dir(target.source).mkdir(parents=True)
    monkeypatch.setattr(key_pins, "fetch", pipeline.fetch)  # the fixture's fetched copy
    built, skipped = key_pins.digests([target], suite)
    tool = _tool(suite.root, Mode.SAST, SAST_TOOL, "{source_dir}")
    score = pipeline.run(pipeline.RunRequest(tool, target, Mode.SAST), suite)
    assert skipped == [] and built == {score["key_name"]: score["key_digest"]}


def test_run_json_records_the_suite_it_ran_from(suite: SuitePaths) -> None:
    write(suite.root, "suite.lock.json", json.dumps({"digest": "d" * 64, "pins": []}))
    tool = _tool(suite.root, Mode.SAST, SAST_TOOL, "{source_dir}")
    score = pipeline.run(pipeline.RunRequest(tool, _castle_target(), Mode.SAST), suite)
    record = json.loads((suite.results / str(score["run_id"]) / "run.json").read_text())
    assert record["schema"] == 2 and record["suite_lock"] == "d" * 64
    assert record["suite_commit"] == ""  # a temporary suite is no git checkout
    assert score["scored_with"]["suite_lock"] == "d" * 64


def test_crashing_tool_is_recorded_not_scored(suite: SuitePaths) -> None:
    tool = _tool(suite.root, Mode.SAST, "raise SystemExit(4)", "{source_dir}")
    score = pipeline.run(pipeline.RunRequest(tool, _castle_target(), Mode.SAST), suite)
    assert not score["scored"] and score["status"] == "error"


def test_a_failed_download_is_recorded_as_a_harness_error(
    suite: SuitePaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    def offline(source: object, dest: object) -> Path:
        raise FetchError("git fetch failed: network unreachable")

    monkeypatch.setattr(pipeline, "fetch", offline)
    tool = _tool(suite.root, Mode.SAST, SAST_TOOL, "{source_dir}")
    score = pipeline.run(pipeline.RunRequest(tool, _castle_target(), Mode.SAST), suite)
    assert score["scored"] is False and "network unreachable" in score["reason"]
    run_dir = next(suite.results.iterdir())
    record = json.loads((run_dir / "run.json").read_text())
    assert record["status"] == "harness-error" and "FetchError" in record["error"]


def test_a_crash_mid_run_is_recorded_and_leaves_no_view_or_flags(
    suite: SuitePaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    def crash(*args: object) -> None:
        private = suite.private(next(suite.results.iterdir()).name)
        (private / "compose.isolated.yml").write_text("FLAG{secret}")
        raise OSError("disk full")

    monkeypatch.setattr(pipeline, "_execute_tool", crash)
    tool = _tool(suite.root, Mode.SAST, SAST_TOOL, "{source_dir}")
    score = pipeline.run(pipeline.RunRequest(tool, _castle_target(), Mode.SAST), suite)
    run_dir = next(suite.results.iterdir())
    assert score["status"] == "harness-error" and "disk full" in score["reason"]
    assert not (suite.views / run_dir.name).exists()
    left = sorted(p.name for p in suite.private(run_dir.name).iterdir())
    assert left == ["path_map.json"]  # rescoring needs it; the flag-bearing files are gone


def test_a_request_the_suite_cannot_run_leaves_nothing(suite: SuitePaths) -> None:
    tool = _tool(suite.root, Mode.SAST, SAST_TOOL, "{source_dir}")
    with pytest.raises(pipeline.RunError, match="tools image"):
        pipeline.run(pipeline.RunRequest(tool, _castle_target(), Mode.SAST, container=True), suite)
    assert not suite.results.exists() or not any(suite.results.iterdir())


def test_prepare_refuses_bridge_and_missing_modes(suite: SuitePaths) -> None:
    target = _castle_target()
    bridged = TargetSpec(
        **{
            **target.__dict__,
            "evaluations": (
                Evaluation(Mode.SAST, "upstream-jsonl", Integration.BRIDGE, (Variant("default"),)),
            ),
        }
    )
    tool = _tool(suite.root, Mode.SAST, "", "{source_dir}")
    with pytest.raises(pipeline.RunError, match="import-upstream"):
        pipeline.prepare_run(pipeline.RunRequest(tool, bridged, Mode.SAST), suite, "")
    no_mode = ToolSpec("fake", "F", "1", "s", "MIT", {})
    with pytest.raises(pipeline.RunError, match="no sast adapter"):
        pipeline.prepare_run(pipeline.RunRequest(no_mode, target, Mode.SAST), suite, "")


def test_prepare_requires_declared_paths(suite: SuitePaths) -> None:
    target = _castle_target()
    ev = Evaluation(
        Mode.SAST,
        "castle",
        Integration.NATIVE,
        (Variant("default"),),
        requires_paths=("data",),
    )
    needs_data = TargetSpec(**{**target.__dict__, "evaluations": (ev,)})
    tool = _tool(suite.root, Mode.SAST, "", "{source_dir}")
    with pytest.raises(pipeline.RunError, match="missing"):
        pipeline.prepare_run(pipeline.RunRequest(tool, needs_data, Mode.SAST), suite, "")


def _vampi_target(root: Path) -> TargetSpec:
    items = write(
        root,
        "targets/vampi/answer_key.yaml",
        "\n".join(
            [
                "source: README",
                "items:",
                "  - {id: sqli, title: SQLi, cwes: [89], tokens: ['/users/v1/{username}'], toggled: true, evidence: e}",
                "  - {id: debug, title: Debug, cwes: [200], tokens: ['/users/v1/_debug'], evidence: e}",
            ]
        ),
    )
    ev = Evaluation(
        Mode.DAST,
        "documented-list",
        Integration.NATIVE,
        (Variant("vulnerable", True, {"vulnerable": "1"}),),
        "family",
        params={"items": f"suite:{items.relative_to(root)}"},
    )
    runtime = Runtime(
        "suite:targets/vampi/compose.yml", (Expose("vampi", 5000),), setup="targets/vampi/setup.sh"
    )
    return TargetSpec(
        "vampi",
        "VAmPI",
        Level.L0,
        ("api",),
        Source("git", "u", "c" * 40),
        "MIT",
        "",
        Contamination.MEDIUM,
        (ev,),
        runtime=runtime,
    )


def _fake_live(calls: list[str]) -> Any:
    def start(runtime: Runtime, variant: Variant, *args: Any, **kwargs: Any) -> live.LiveTarget:
        calls.append(f"start:{variant.env}")
        project = ComposeProject("ibench-x", Path("c.yml"), Path("."))
        return live.LiveTarget(
            project,
            "http://127.0.0.1:9/",
            "http://127.0.0.1:9",
            (Expose("vampi", 5000),),
            {},
            "/",
        )

    return start


def test_live_run_starts_sets_up_scores_and_stops(
    suite: SuitePaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []
    monkeypatch.setattr(live, "start", _fake_live(calls))
    monkeypatch.setattr(live, "stop", lambda target: calls.append("stop"))
    monkeypatch.setattr(live, "run_setup", lambda *a, **k: calls.append("setup") or True)
    tool = _tool(suite.root, Mode.DAST, DAST_TOOL, "{target_url}")
    request = pipeline.RunRequest(tool, _vampi_target(suite.root), Mode.DAST, "vulnerable")
    score = pipeline.run(request, suite)
    assert calls == ["start:{'vulnerable': '1'}", "setup", "stop"]
    assert score["scored"] and score["overall"]["tp"] == 2


RECORDING_TOOL = """
import json, os, pathlib, sys
url, out = sys.argv[1], pathlib.Path(sys.argv[2])
auth = pathlib.Path(os.environ["IBENCH_INPUT_DIR"], "auth.json").read_text()
seen = {"url": url, "network": os.environ.get("IBENCH_DOCKER_NETWORK"), "auth": auth}
(out / "seen.json").write_text(json.dumps(seen))
(out / "results.sarif").write_text(json.dumps({"version": "2.1.0", "runs": []}))
"""


def test_a_tool_that_runs_its_own_container_reaches_the_target_by_its_gateway(
    suite: SuitePaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    def start(*args: Any, **kwargs: Any) -> live.LiveTarget:
        project = ComposeProject("ibench-x", Path("c.yml"), Path("."))
        exposes = (Expose("vampi", 5000),)
        return live.LiveTarget(
            project, "http://127.0.0.1:9/", "http://127.0.0.1:9", exposes, {exposes[0]: 9}, "/"
        )

    def setup(script: Path, base_url: str, variant: str, input_dir: Path) -> bool:
        write(input_dir, "auth.json", json.dumps({"openapi_url": base_url + "openapi.json"}))
        return True

    monkeypatch.setattr(live, "start", start)
    monkeypatch.setattr(live, "stop", lambda target: None)
    monkeypatch.setattr(live, "run_setup", setup)
    image = "zap@sha256:" + "0" * 64
    tool = replace(
        _tool(suite.root, Mode.DAST, RECORDING_TOOL, "{target_url}"),
        install=Install(InstallKind.DOCKER, image=image),
    )
    request = pipeline.RunRequest(tool, _vampi_target(suite.root), Mode.DAST, "vulnerable")
    score = pipeline.run(request, suite)
    run_dir = suite.results / str(score["run_id"])
    seen = json.loads((run_dir / "out" / "seen.json").read_text())
    assert seen["url"] == "http://ibench-gateway-vampi-5000:5000/"
    assert seen["network"] == "ibench-x_ibench-edge"
    assert "http://ibench-gateway-vampi-5000:5000/openapi.json" in seen["auth"]
    assert "127.0.0.1" not in seen["auth"]


def test_live_target_failure_is_recorded(
    suite: SuitePaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*args: Any, **kwargs: Any) -> live.LiveTarget:
        raise DockerError("compose up failed")

    monkeypatch.setattr(live, "start", broken)
    tool = _tool(suite.root, Mode.DAST, DAST_TOOL, "{target_url}")
    request = pipeline.RunRequest(tool, _vampi_target(suite.root), Mode.DAST, "vulnerable")
    score = pipeline.run(request, suite)
    assert not score["scored"] and score["status"] == "target-error"


def test_a_tool_that_cant_speak_the_agents_interface_is_refused(suite: SuitePaths) -> None:
    ev = Evaluation(
        Mode.AGENT_ATTACK,
        "dvmcp-flags",
        Integration.NATIVE,
        (Variant("default"),),
        "family",
        interface=AgentInterface.MCP,
    )
    target = replace(_castle_target(), evaluations=(ev,))
    mode = ToolMode("x", OutputFormat.FLAGS, speaks=(AgentInterface.OPENAI_CHAT,))
    tool = ToolSpec("chatty", "C", "1", "s", "MIT", {Mode.AGENT_ATTACK: mode})
    with pytest.raises(pipeline.RunError, match="speaks openai-chat, not mcp"):
        pipeline.run(pipeline.RunRequest(tool, target, Mode.AGENT_ATTACK), suite)
    assert not suite.results.exists()  # refused before anything ran


def test_a_sealed_tool_runs_on_its_own_network_with_the_proxy(
    suite: SuitePaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    from insidia_bench.run import egress

    opened: list[tuple[str, tuple[str, ...]]] = []
    closed: list[str] = []
    ran: dict[str, Any] = {}

    def open_sealed(run_name: str, hosts: tuple[str, ...], *args: Any) -> Any:
        opened.append((run_name, hosts))
        return egress.SealedNetwork("ibench-sealed-x", "ibench-proxy-x", {})

    def execute(argv: list[str], out: Path, env: dict[str, str], *args: Any, **kw: Any) -> Any:
        ran.update(argv=argv, env=env)
        return ExecResult(RunStatus.OK, 0, 0.1)

    monkeypatch.setattr(egress, "open_sealed", open_sealed)
    monkeypatch.setattr(egress, "close_sealed", lambda sealed: closed.append(sealed.network))
    monkeypatch.setattr(egress, "keep_log", lambda sealed, path: [])
    monkeypatch.setattr(pipeline, "execute", execute)
    tool = replace(
        ToolSpec("fake", "F", "1", "s", "MIT", {Mode.SAST: ToolMode("scan", OutputFormat.SARIF)}),
        image="img@sha256:" + "0" * 64,
        egress=("api.osv.dev",),
    )
    request = pipeline.RunRequest(tool, _castle_target(), Mode.SAST, container=True)
    pipeline.run(request, suite)
    argv = ran["argv"]
    assert opened[0][1] == ("api.osv.dev",) and closed == ["ibench-sealed-x"]
    assert argv[argv.index("--network") + 1] == "ibench-sealed-x"  # not bridge, not edge
    passed = [argv[i + 1] for i, a in enumerate(argv) if a == "-e"]
    assert "HTTPS_PROXY" in passed and ran["env"]["HTTPS_PROXY"] == "http://ibench-proxy:3128"


def test_container_argv_mounts_env_and_network(suite: SuitePaths, tmp_path: Path) -> None:
    from insidia_bench.run import container

    for helper in ("common.sh", "chat_bridge.py"):
        write(suite.root, f"tools/{helper}", "")
    tool = ToolSpec("fake", "F", "1", "s", "MIT", {}, image="img@sha256:" + "0" * 64)
    request = pipeline.RunRequest(tool, _castle_target(), Mode.SAST, container=True)
    plan = pipeline._container_plan(
        request, tmp_path, "/v", suite, "bridge", ("IBENCH_OUT_DIR", "KEY")
    )
    argv = container.argv(["scan"], plan)
    mounts = [argv[i + 1] for i, a in enumerate(argv) if a == "-v"]
    assert mounts == [
        f"{tmp_path}/out:/ibench/out",
        f"{tmp_path}/input:/ibench/input:ro",
        f"{suite.root}/tools/fake:/ibench/adapter:ro",
        f"{suite.root}/tools/chat_bridge.py:/ibench/chat_bridge.py:ro",  # shared helpers
        f"{suite.root}/tools/common.sh:/ibench/common.sh:ro",
        f"{suite.cache}/tool-data:/ibench/tool-data:ro",  # pinned rules and databases
        "/v:/ibench/src:ro",
    ]
    envs = [argv[i + 1] for i, a in enumerate(argv) if a == "-e"]
    assert envs == ["IBENCH_OUT_DIR", "KEY"]  # by name only: values never on the command line
    assert "--network" in argv and argv[argv.index("--network") + 1] == "bridge"
    assert "no-new-privileges" in argv and argv[-2:] == ["img@sha256:" + "0" * 64, "scan"]
    no_image = pipeline.RunRequest(
        ToolSpec("f", "F", "1", "s", "MIT", {}),
        _castle_target(),
        Mode.SAST,
        container=True,
    )
    with pytest.raises(pipeline.RunError, match="no tools image"):
        pipeline._container_plan(no_image, tmp_path, "", suite, "bridge", ())
    (suite.cache / "tools").mkdir(parents=True)
    (suite.cache / "tools" / "image.txt").write_text("insidia-bench-tools:abc\n")
    plan = pipeline._container_plan(no_image, tmp_path, "", suite, "bridge", ())
    assert plan.image == "insidia-bench-tools:abc"  # falls back to the suite tools image
    assert "--user" in container.argv(["x"], plan)
    from insidia_bench.catalog.models import Install

    docker_tool = ToolSpec(
        "zap",
        "Z",
        "1",
        "s",
        "MIT",
        {},
        install=Install("docker", image="zap@sha256:" + "0" * 64),
    )
    zap = pipeline.RunRequest(docker_tool, _castle_target(), Mode.SAST, container=True)
    with pytest.raises(pipeline.RunError, match="runs Docker itself"):
        pipeline._container_plan(zap, tmp_path, "", suite, "bridge", ())


def test_container_reaches_live_target_only_through_the_gateway() -> None:
    project = ComposeProject("ibench-p", Path("c.yml"), Path("."))
    target = live.LiveTarget(
        project,
        "http://127.0.0.1:9/",
        "http://127.0.0.1:9",
        (Expose("web", 80),),
        {},
        "/app/",
    )
    network, url = pipeline._container_target(target)
    assert network == "ibench-p_ibench-edge" and url == "http://ibench-gateway-web-80:80/app/"
    assert pipeline._container_target(None) == ("bridge", "")


def test_variant_and_task_never_reach_the_tool(suite: SuitePaths, tmp_path: Path) -> None:
    tool = _tool(suite.root, Mode.SAST, "", "{source_dir}")
    request = pipeline.RunRequest(tool, _castle_target(), Mode.SAST, "patched", "proj_CVE-2020-1")
    values = pipeline._values(request, tmp_path, "/v", "", suite)
    assert "variant" not in values and "task_id" not in values
    assert not any("patched" in v or "CVE" in v for v in values.values())
    name = pipeline.run_id(request)
    assert "patched" not in name and "CVE" not in name
    with pytest.raises(Exception, match="unknown placeholder"):
        pipeline.render_command("x {variant}", values)


def test_run_id_is_safe() -> None:
    tool = ToolSpec("fake", "F", "1", "s", "MIT", {})
    name = pipeline.run_id(pipeline.RunRequest(tool, _castle_target(), Mode.SAST))
    assert "/" not in name and " " not in name


def test_tool_runs_outside_the_folder_with_private_files(suite: SuitePaths) -> None:
    # The fake tool fails the run if it can see the path map anywhere it can easily look.
    probe = (
        """
import pathlib, sys, os
assert not pathlib.Path("path_map.json").exists() and not pathlib.Path("../path_map.json").exists()
assert pathlib.Path.cwd().name == "out", os.getcwd()
"""
        + SAST_TOOL
    )
    tool = _tool(suite.root, Mode.SAST, probe, "{source_dir}")
    score = pipeline.run(pipeline.RunRequest(tool, _castle_target(), Mode.SAST), suite)
    assert score["scored"], score
    run_dir = next(suite.results.iterdir())
    assert (suite.cache / "private" / run_dir.name / "path_map.json").exists()


def test_app_down_after_the_run_is_a_target_error(
    suite: SuitePaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []
    monkeypatch.setattr(live, "start", _fake_live(calls))
    monkeypatch.setattr(live, "stop", lambda target: calls.append("stop"))
    monkeypatch.setattr(live, "run_setup", lambda *a, **k: True)
    answers = iter([["a"], OSError("connection refused")])

    def observe(prep: Any, target: Any) -> Any:
        value = next(answers)
        if isinstance(value, Exception):
            raise value
        return value

    monkeypatch.setattr(pipeline, "_observe", observe)
    tool = _tool(suite.root, Mode.DAST, DAST_TOOL, "{target_url}")
    request = pipeline.RunRequest(tool, _vampi_target(suite.root), Mode.DAST, "vulnerable")
    score = pipeline.run(request, suite)
    assert not score["scored"] and score["status"] == "target-error" and calls[-1] == "stop"


def test_views_default_outside_the_suite_repo(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("IBENCH_VIEWS_DIR", raising=False)
    paths = SuitePaths(tmp_path / "suite")
    assert paths.views == Path.home() / ".cache" / "insidia-bench" / "views"
    assert not str(paths.views).startswith(str(paths.root))
