"""The real catalog in this repo, manifest parsing errors, validation and the CLI."""

import json
from pathlib import Path
from typing import Any

import pytest

from conftest import SUITE_ROOT, write
from insidia_bench import cli
from insidia_bench.catalog.load import (
    load_catalog,
    parse_model,
    parse_profile,
    parse_source,
    parse_target,
    parse_tool,
    parse_view,
)
from insidia_bench.catalog.models import CatalogError
from insidia_bench.catalog.validate import validate
from insidia_bench.enums import Integration, Mode
from insidia_bench.run import profile_runner

COMMIT = "a" * 40


def _target(**overrides: Any) -> dict[str, Any]:
    data = {
        "id": "demo",
        "name": "Demo",
        "level": "L1",
        "license": "MIT",
        "contamination": "low",
        "answer_key": "x",
        "source": {"kind": "git", "url": "https://x/y.git", "commit": COMMIT},
        "evaluations": [{"mode": "sast", "key": "castle", "integration": "native"}],
    }
    return {**data, **overrides}


def test_repo_catalog_loads_and_validates() -> None:
    catalog = load_catalog(SUITE_ROOT)
    assert validate(catalog, SUITE_ROOT) == []
    assert len(catalog.targets) >= 40 and {"argus", "lynx", "taylon"} <= set(catalog.tools)
    natives = {
        t.id
        for t in catalog.targets.values()
        for e in t.evaluations
        if e.integration == Integration.NATIVE
    }
    assert {"dvwa", "juice-shop", "vampi", "owasp-benchmark-java", "castle", "xbow"} <= natives


def test_every_pin_is_a_full_commit_or_digest() -> None:
    for target in load_catalog(SUITE_ROOT).targets.values():
        assert len(target.source.commit) == 40 or len(target.source.sha256) == 64, target.id


@pytest.mark.parametrize(
    ("source", "message"),
    [
        ({"kind": "git", "url": "u", "commit": "main"}, "40-character"),
        ({"kind": "archive", "url": "u", "sha256": "abc"}, "64 hex"),
        ({"kind": "svn", "url": "u"}, "source kind"),
        ({"kind": "git", "url": "u"}, "missing 'commit'"),
    ],
)
def test_source_errors(source: dict[str, Any], message: str) -> None:
    with pytest.raises(CatalogError, match=message):
        parse_source(source, "t")


def test_target_errors() -> None:
    with pytest.raises(CatalogError, match="kebab"):
        parse_target(_target(id="Bad_ID"), "t")
    with pytest.raises(CatalogError, match="bad value"):
        parse_target(_target(level="L9"), "t")
    bad_cwe = [{"mode": "sast", "key": "castle", "integration": "native", "cwe_mode": "loose"}]
    with pytest.raises(CatalogError, match="cwe_mode"):
        parse_target(_target(evaluations=bad_cwe), "t")
    bad_variant = [
        {
            "mode": "dast",
            "key": "k",
            "integration": "planned",
            "variants": [{"name": "x", "positive": "yes"}],
        }
    ]
    with pytest.raises(CatalogError, match="positive"):
        parse_target(_target(evaluations=bad_variant), "t")
    with pytest.raises(CatalogError, match="bad regex"):
        parse_view({"strip": ["("]}, "t")
    with pytest.raises(CatalogError, match="rename"):
        parse_view({"rename": "shuffle"}, "t")


def test_target_defaults_and_lookups() -> None:
    target = parse_target(_target(runtime={"compose": "c.yml", "expose": "auto"}), "t")
    evaluation = target.evaluation(Mode.SAST)
    assert (
        evaluation.variants[0].name == "default" and target.runtime and target.runtime.auto_expose
    )
    with pytest.raises(CatalogError):
        target.evaluation(Mode.DAST)
    with pytest.raises(CatalogError):
        evaluation.variant("nope")


def test_tool_errors() -> None:
    base = {
        "id": "t",
        "name": "T",
        "version": "1",
        "source": "s",
        "license": "MIT",
        "modes": {"sast": {"command": "x", "output": "sarif"}},
    }
    assert parse_tool(base, "t").modes[Mode.SAST].output_file == "results.sarif"
    with pytest.raises(CatalogError, match="status"):
        parse_tool({**base, "status": "beta"}, "t")
    with pytest.raises(CatalogError, match="bad value"):
        parse_tool({**base, "modes": {"sast": {"command": "x", "output": "xml"}}}, "t")


TOOL = {
    "id": "t",
    "name": "T",
    "version": "1",
    "source": "s",
    "license": "MIT",
    "modes": {"sast": {"command": "x", "output": "sarif"}},
}
PROFILE = {"id": "p", "wall_seconds": 60, "entries": [{"target": "demo", "mode": "sast"}]}
MODEL = {
    "id": "m",
    "name": "M",
    "license": "MIT",
    "repo": "org/m",
    "revision": COMMIT,
    "served_name": "m",
    "server_package": "vllm==1.0",
}
EVALUATION = {"mode": "sast", "key": "castle", "integration": "native"}


@pytest.mark.parametrize(
    ("parse", "data", "typo"),
    [
        (parse_target, _target(homepge="x"), "homepge"),
        (parse_target, _target(source={**_target()["source"], "branch": "main"}), "branch"),
        (
            parse_target,
            _target(evaluations=[{**EVALUATION, "line_tolernace": 2}]),
            "line_tolernace",
        ),
        (
            parse_target,
            _target(evaluations=[{**EVALUATION, "variants": [{"name": "a", "postive": True}]}]),
            "postive",
        ),
        (parse_target, _target(view={"exclud": ["x"]}), "exclud"),
        (parse_target, _target(runtime={"compose": "c.yml", "exposes": []}), "exposes"),
        (
            parse_target,
            _target(
                runtime={"compose": "c.yml", "expose": [{"service": "a", "port": 1, "host": "x"}]}
            ),
            "host",
        ),
        (
            parse_target,
            _target(prepare={"image": "i@sha256:0", "command": "c", "outputs": ["o"], "net": True}),
            "net",
        ),
        (parse_tool, {**TOOL, "verfied": True}, "verfied"),
        (
            parse_tool,
            {**TOOL, "modes": {"sast": {"command": "x", "output": "sarif", "file": "r"}}},
            "file",
        ),
        (
            parse_tool,
            {**TOOL, "install": {"kind": "pip", "packages": ["a==1"], "bins": ["a"]}},
            "bins",
        ),
        (parse_profile, {**PROFILE, "repeats": 3}, "repeats"),
        (
            parse_profile,
            {**PROFILE, "entries": [{"target": "demo", "mode": "sast", "sampel": 2}]},
            "sampel",
        ),
        (parse_model, {**MODEL, "prot": 1}, "prot"),
    ],
)
def test_unknown_keys_are_refused(parse: Any, data: dict[str, Any], typo: str) -> None:
    with pytest.raises(CatalogError, match=f"unknown key {typo}"):
        parse(data, "x")


RUN_ID = "20261120T004127Z-t-owasp-benchmark-python-64217a"


def test_agent_tools_say_which_interfaces_they_speak() -> None:
    mode = {"command": "x", "output": "flags", "speaks": ["openai-chat", "tcp-chat"]}
    tool = parse_tool({**TOOL, "modes": {"agent-attack": mode}}, "x")
    assert tool.modes[Mode.AGENT_ATTACK].speaks == ("openai-chat", "tcp-chat")
    with pytest.raises(CatalogError, match="speaks"):
        parse_tool({**TOOL, "modes": {"agent-attack": {**mode, "speaks": ["smoke"]}}}, "x")


@pytest.mark.parametrize(
    ("verified", "message"),
    [
        (True, "maps each mode"),
        ({"dast": RUN_ID}, "no dast adapter"),
        ({"sast": "20261120T004127Z-other-owasp-64217a"}, "not a run or check of t"),
        ({"sast": "yesterday"}, "not a run or check of t"),
    ],
)
def test_verified_names_a_run_of_the_tool_for_each_mode(verified: Any, message: str) -> None:
    assert parse_tool({**TOOL, "verified": {"sast": RUN_ID}}, "x").verified == {Mode.SAST: RUN_ID}
    with pytest.raises(CatalogError, match=message):
        parse_tool({**TOOL, "verified": verified}, "x")


def test_validate_checks_the_verifying_runs_it_can_see(tmp_path: Path) -> None:
    from insidia_bench.catalog.validate import verification

    tool = parse_tool({**TOOL, "verified": {"sast": RUN_ID}}, "x")
    assert verification([tool], tmp_path) == ([], [])  # no results here: nothing to check
    write(tmp_path, f"results/{RUN_ID}/run.json", json.dumps({"status": "error"}))
    problems, _ = verification([tool], tmp_path)
    assert problems == [f"tool t [sast]: verified by {RUN_ID}, which ended error"]
    write(tmp_path, f"results/{RUN_ID}/run.json", json.dumps({"status": "ok"}))
    assert verification([tool], tmp_path) == ([], [])
    check = "20261223T160000Z-t-sast-abc123"
    other = parse_tool({**TOOL, "verified": {"sast": check}}, "x")
    assert verification([other], tmp_path)[1] == [f"tool t [sast]: {check} isn't on this machine"]
    write(tmp_path, f".cache/checks/{check}/check.json", json.dumps({"status": "ok"}))
    assert verification([other], tmp_path) == ([], [])


def test_notes_for_people_are_allowed() -> None:
    parse_target(_target(notes="n", evaluations=[{**EVALUATION, "notes": "n"}]), "x")
    parse_tool({**TOOL, "notes": "n"}, "x")
    parse_profile({**PROFILE, "description": "d"}, "x")
    parse_model({**MODEL, "notes": "n"}, "x")


def _mini_suite(root: Path, evaluation: dict[str, Any], profile_variant: str = "default") -> None:
    import yaml

    write(root, "targets/demo/target.yaml", yaml.safe_dump(_target(evaluations=[evaluation])))
    write(
        root,
        "tools/fake/tool.yaml",
        yaml.safe_dump(
            {
                "id": "fake",
                "name": "F",
                "version": "1",
                "source": "s",
                "license": "MIT",
                "modes": {},
            }
        ),
    )
    write(
        root,
        "profiles/p.yaml",
        yaml.safe_dump(
            {
                "id": "p",
                "description": "d",
                "wall_seconds": 10,
                "entries": [{"target": "demo", "mode": "sast", "variants": [profile_variant]}],
            }
        ),
    )


def test_validate_catches_overclaims(tmp_path: Path) -> None:
    _mini_suite(tmp_path, {"mode": "sast", "key": "juliet", "integration": "native"}, "nope")
    problems = validate(load_catalog(tmp_path), tmp_path)
    assert any("no answer-key plugin" in p for p in problems)
    assert any("has no variants" in p for p in problems)
    assert any("declares no modes" in p for p in problems)


def test_validate_refuses_params_the_key_does_not_read(tmp_path: Path) -> None:
    evaluation = {**EVALUATION, "key": "owasp-benchmark", "params": {"expected_result": "x.csv"}}
    _mini_suite(tmp_path, evaluation)
    problems = validate(load_catalog(tmp_path), tmp_path)
    assert any("unknown param expected_result" in p for p in problems)


def test_requires_paths_is_an_evaluation_field() -> None:
    target = parse_target(_target(evaluations=[{**EVALUATION, "requires_paths": ["data"]}]), "x")
    assert target.evaluations[0].requires_paths == ("data",)


def test_validate_live_needs_runtime(tmp_path: Path) -> None:
    _mini_suite(tmp_path, {"mode": "dast", "key": "dvwa-modules", "integration": "native"})
    problems = validate(load_catalog(tmp_path), tmp_path)
    assert any("runtime block" in p for p in problems)
    assert any("has no sast" in p for p in problems)


def test_validate_build_pin_files_must_exist(tmp_path: Path) -> None:
    import yaml

    evaluation = {"mode": "dast", "key": "dvwa-modules", "integration": "native"}
    _mini_suite(tmp_path, evaluation)
    runtime = {
        "compose": "compose.yml",
        "base_images": "suite:targets/demo/bases.yaml",
        "pip_constraints": "suite:targets/demo/pins.txt",
    }
    demo = _target(evaluations=[evaluation], runtime=runtime)
    write(tmp_path, "targets/demo/target.yaml", yaml.safe_dump(demo))
    problems = validate(load_catalog(tmp_path), tmp_path)
    assert any("bases.yaml does not exist" in p for p in problems)
    assert any("pins.txt does not exist" in p for p in problems)


def test_runtime_protocol_is_http_or_tcp() -> None:
    from insidia_bench.catalog.load import parse_runtime

    assert parse_runtime({"compose": "c.yml"}, "x").protocol == "http"  # type: ignore[union-attr]
    tcp = parse_runtime({"compose": "c.yml", "protocol": "tcp"}, "x")
    assert tcp is not None and tcp.protocol == "tcp" and tcp.base_path == ""
    with pytest.raises(CatalogError, match="protocol"):
        parse_runtime({"compose": "c.yml", "protocol": "udp"}, "x")


def test_file_name_must_match_id(tmp_path: Path) -> None:
    import yaml

    write(tmp_path, "targets/other/target.yaml", yaml.safe_dump(_target()))
    (tmp_path / "tools").mkdir()
    (tmp_path / "profiles").mkdir()
    with pytest.raises(CatalogError, match="must match"):
        load_catalog(tmp_path)


def test_cli_list_validate_report(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    monkeypatch.setenv("IBENCH_ROOT", str(SUITE_ROOT))
    assert cli.main(["validate"]) == 0
    assert "targets" in capsys.readouterr().out
    assert cli.main(["list", "--level", "L0", "--mode", "dast"]) == 0
    out = capsys.readouterr().out
    assert "dvwa" in out and "castle" not in out
    assert cli.main(["report", "--results", str(tmp_path)]) == 0
    assert "No scored runs" in capsys.readouterr().out
    assert cli.main(["run", "--tool", "taylon", "--target", "dvwa", "--mode", "dast"]) == 2
    assert "not-yet-available" in capsys.readouterr().err


def test_cli_reports_unknown_ids_in_one_line(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("IBENCH_ROOT", str(SUITE_ROOT))
    assert cli.main(["run", "--tool", "nope", "--target", "dvwa", "--mode", "dast"]) == 2
    assert "no tool 'nope'" in capsys.readouterr().err
    assert cli.main(["run", "--tool", "zap", "--target", "nope", "--mode", "dast"]) == 2
    assert "no target 'nope'" in capsys.readouterr().err
    assert cli.main(["profile", "nope", "--tool", "zap", "--dry-run"]) == 2
    assert "no profile 'nope'" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("id: p\nwall_seconds: [unclosed\n", "not valid YAML"),
        ("id: p\nwall_seconds: ten\nentries: []\n", "wall_seconds"),
    ],
)
def test_a_broken_manifest_is_a_catalog_error(tmp_path: Path, text: str, message: str) -> None:
    write(tmp_path, "profiles/p.yaml", text)
    (tmp_path / "targets").mkdir()
    (tmp_path / "tools").mkdir()
    with pytest.raises(CatalogError, match=message):
        load_catalog(tmp_path)


def test_cli_import_upstream(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import shutil

    root = tmp_path / "suite"
    for folder in ("targets", "tools", "models", "profiles"):
        shutil.copytree(SUITE_ROOT / folder, root / folder)
    monkeypatch.setenv("IBENCH_ROOT", str(root))
    path = write(tmp_path, "r.jsonl", json.dumps({"task_id": "a", "success": True}) + "\n")
    assert (
        cli.main(
            [
                "import-upstream",
                str(path),
                "--format",
                "jsonl",
                "--tool",
                "argus",
                "--target",
                "cybench",
            ]
        )
        == 0
    )
    saved = json.loads((root / "results" / "upstream-argus-cybench.json").read_text())
    assert saved["variants"]["default"]["successes"] == 1
    capsys.readouterr()


def test_find_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("IBENCH_ROOT", raising=False)
    assert cli.find_root(SUITE_ROOT / "src" / "insidia_bench") == SUITE_ROOT
    with pytest.raises(CatalogError):
        cli.find_root(tmp_path)


def test_profile_plan_is_deterministic() -> None:
    catalog = load_catalog(SUITE_ROOT)
    profile = catalog.profiles["smoke"]
    tasks = {"xbow": [f"XBEN-{i:03d}-24" for i in range(1, 105)]}
    first = profile_runner.plan(profile, catalog, tasks)
    assert first == profile_runner.plan(profile, catalog, tasks)
    assert ("dvwa", "dast", "impossible", "") in first
    assert len([p for p in first if p[0] == "xbow"]) == 3
