"""Adapters keep the contract in ADAPTERS.md: refuse an unpinned tool version, exit 0 only
when the tool finished, and leave the output the manifest names.

Each adapter runs against a fake of its tool, so these tests need no tool installed. The
adapters left out need the network (Nuclei's templates), Docker (ZAP) or Argus's own
scan layout; shellcheck still covers them in CI.
"""

import hashlib
import importlib.util
import json
import re
import subprocess
from pathlib import Path
from types import ModuleType

import pytest

from conftest import SUITE_ROOT, write
from insidia_bench.catalog.load import load_catalog
from insidia_bench.enums import Mode
from insidia_bench.scoring.findings import Finding, parse_sarif

CATALOG = load_catalog(SUITE_ROOT)
SIMPLE = [
    ("bandit", Mode.SAST),
    ("gitleaks", Mode.SECRETS),
    ("lynx", Mode.SAST),
    ("osv-scanner", Mode.SCA),
    ("semgrep", Mode.SAST),
    ("trivy", Mode.IAC),
    ("trivy", Mode.SCA),
    ("trufflehog", Mode.SECRETS),
]

# Prints the version it is told to, writes an empty SARIF where the tool would, or one
# JSON line to stdout for tools that report there, and exits with the code it is told to.
FAKE_TOOL = """#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
if args[:1] in (["--version"], ["version"]):
    print(os.environ["FAKE_VERSION"])
    sys.exit(0)
sarif = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "fake"}}, "results": []}]}
for flag in ("-o", "--output", "--report-path", "--sarif"):
    if flag in args:
        with open(args[args.index(flag) + 1], "w") as handle:
            json.dump(sarif, handle)
        break
else:
    print("{}")
sys.exit(int(os.environ.get("FAKE_EXIT", "0")))
"""


def _script(tool: str, mode: Mode) -> Path:
    return SUITE_ROOT / "tools" / tool / f"{mode.value}.sh"


def _pinned(script: Path) -> tuple[str, str]:
    """(command, version) from the adapter's own require_version line."""
    found = re.search(r'require_version (\S+) "([^"]+)"', script.read_text())
    assert found, script
    return found.group(1), found.group(2)


def _seed_pinned_data(script: Path, data: Path) -> None:
    """Put a stand-in where the adapter keeps its pinned data file, so no test downloads it
    (pinned_file trusts a file the cache already holds under its digest name)."""
    text = script.read_text()
    sha = re.search(r'^sha256="([0-9a-f]{64})"', text, re.MULTILINE)
    name = re.search(r'pinned_file "\$url" "\$sha256" (\S+)\)', text)
    if sha and name:
        write(data, f"{sha.group(1)[:16]}-{name.group(1)}", "rules: []\n")


def _run(
    tmp_path: Path, tool: str, mode: Mode, version: str = "", code: int = 0
) -> subprocess.CompletedProcess[str]:
    script = _script(tool, mode)
    command, pinned = _pinned(script)
    _seed_pinned_data(script, tmp_path / "tool-data")
    fake = write(tmp_path, f"bin/{command}", FAKE_TOOL)
    fake.chmod(0o755)
    src, out = tmp_path / "src", tmp_path / "out"
    src.mkdir(exist_ok=True)
    out.mkdir(exist_ok=True)
    env = {
        "PATH": f"{fake.parent}:/usr/bin:/bin",
        "HOME": str(tmp_path),
        "IBENCH_OUT_DIR": str(out),
        "IBENCH_TOOL_DATA": str(tmp_path / "tool-data"),
        "FAKE_VERSION": f"{command} version {version or pinned}",
        "FAKE_EXIT": str(code),
    }
    return subprocess.run(
        ["bash", str(script), str(src), str(out)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )


@pytest.mark.parametrize(("tool", "mode"), SIMPLE)
def test_adapter_finishes_and_leaves_the_manifest_output(
    tmp_path: Path, tool: str, mode: Mode
) -> None:
    done = _run(tmp_path, tool, mode)
    assert done.returncode == 0, done.stderr
    assert (tmp_path / "out" / CATALOG.tools[tool].modes[mode].output_file).is_file()
    assert _pinned(_script(tool, mode))[1] in (tmp_path / "out" / "tool-version.txt").read_text()


@pytest.mark.parametrize(("tool", "mode"), SIMPLE)
def test_adapter_refuses_an_unpinned_version(tmp_path: Path, tool: str, mode: Mode) -> None:
    pinned = _pinned(_script(tool, mode))[1]
    done = _run(tmp_path, tool, mode, version=pinned + "0")  # 1.9.4 must not accept 1.9.40
    assert done.returncode == 3 and "is pinned" in done.stderr


@pytest.mark.parametrize(("tool", "mode"), SIMPLE)
def test_a_tool_that_did_not_finish_fails_the_adapter(
    tmp_path: Path, tool: str, mode: Mode
) -> None:
    assert _run(tmp_path, tool, mode, code=99).returncode != 0


def _pinned_file(tmp_path: Path, url: str, sha: str) -> subprocess.CompletedProcess[str]:
    common = SUITE_ROOT / "tools" / "common.sh"
    return subprocess.run(
        ["bash", "-c", f'source "{common}"; pinned_file "{url}" "{sha}" rules.yaml'],
        env={"PATH": "/usr/bin:/bin", "IBENCH_TOOL_DATA": str(tmp_path / "data")},
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )


def test_pinned_data_is_downloaded_once_and_must_match_its_digest(tmp_path: Path) -> None:
    upstream = write(tmp_path, "upstream/rules.yaml", "rules: []\n")
    sha = hashlib.sha256(upstream.read_bytes()).hexdigest()
    done = _pinned_file(tmp_path, upstream.as_uri(), sha)
    assert done.returncode == 0, done.stderr
    kept = Path(done.stdout.strip())
    assert kept.read_text() == "rules: []\n" and kept.parent == tmp_path / "data"
    upstream.write_text("rules: [changed]\n")  # kept, so upstream isn't read again
    assert _pinned_file(tmp_path, upstream.as_uri(), sha).stdout.strip() == str(kept)
    changed = _pinned_file(tmp_path, upstream.as_uri(), "0" * 64)
    assert changed.returncode == 3 and "changed upstream" in changed.stderr
    assert sorted(p.name for p in (tmp_path / "data").iterdir()) == [kept.name]


def test_osv_scanner_exit_one_means_it_found_something(tmp_path: Path) -> None:
    assert _run(tmp_path, "osv-scanner", Mode.SCA, code=1).returncode == 0
    assert _run(tmp_path, "osv-scanner", Mode.SCA, code=2).returncode == 2


def _helper(path: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(Path(path).stem, SUITE_ROOT / path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_zap_plan_imports_the_openapi_document_every_tool_gets(tmp_path: Path) -> None:
    plan = _helper("tools/zap/plan.py").plan
    write(tmp_path, "auth.json", json.dumps({"openapi_url": "http://t/openapi.json"}))
    jobs = plan("http://t/", 3600, str(tmp_path))["jobs"]
    assert [j["type"] for j in jobs][:2] == ["openapi", "spider"]
    assert jobs[3]["parameters"]["maxScanDurationInMins"] == 27  # (60 - 5) // 2
    assert plan("http://t/", 60, "")["jobs"][0]["type"] == "spider"


def _read_back(sarif: dict[str, object], tmp_path: Path) -> list[Finding]:
    return parse_sarif(write(tmp_path, "r.sarif", json.dumps(sarif)))


def test_trufflehog_results_become_sarif_findings(tmp_path: Path) -> None:
    convert = _helper("tools/trufflehog/to_sarif.py").convert
    line = {
        "DetectorName": "AWS",
        "Verified": False,
        "SourceMetadata": {"Data": {"Filesystem": {"file": "./data/x y%.py", "line": 4}}},
    }
    found = _read_back(convert([json.dumps(line), ""]), tmp_path)
    assert found == [Finding("AWS", (798,), "data/x y%.py", 4, 4, message="unverified")]


def test_nuclei_results_become_sarif_findings_with_url_and_cwe(tmp_path: Path) -> None:
    convert = _helper("tools/nuclei/to_sarif.py").convert
    lines = [
        {
            "template-id": "http-missing-security-headers",
            "matcher-name": "x-frame-options",
            "matched-at": "http://127.0.0.1:9/",
            "info": {
                "name": "Missing headers",
                "severity": "high",
                "classification": {"cwe-id": ["cwe-693"]},
            },
        },
        {"template-id": "tech-detect", "matched-at": "http://127.0.0.1:9/app", "info": {}},
    ]
    found = _read_back(convert([json.dumps(x) for x in lines]), tmp_path)
    assert found[0].rule == "http-missing-security-headers:x-frame-options"
    assert found[0].cwes == (693,) and found[0].url == "http://127.0.0.1:9/"
    assert found[0].level == "error" and found[0].message == "Missing headers"
    assert found[1].cwes == () and found[1].url.endswith("/app")
    assert _read_back(convert([]), tmp_path) == []
    with pytest.raises(AttributeError):  # a line that isn't a result fails the adapter
        convert(["[1,2]"])


def test_argus_config_authorizes_only_the_lab_host_and_sends_cookies(tmp_path: Path) -> None:
    config = _helper("tools/argus/config.py").config
    write(tmp_path, "auth.json", json.dumps({"cookies": {"PHPSESSID": "abc"}}))
    text = config("http://ibench-gateway-web-80/", "web", "GET", str(tmp_path))
    assert 'host: "ibench-gateway-web-80"\n    authorized: true' in text
    assert 'Cookie: "PHPSESSID=abc"' in text and "method: GET" in text
    assert "authorized" not in config("http://127.0.0.1:9/", "api", "POST", "")


# A fake of an agent tool: answers its version check, records every other call.
AGENT_FAKE = """#!/usr/bin/env bash
if [[ "$1" == "--version" ]]; then echo "garak LLM vulnerability scanner v$FAKE_VERSION"; exit 0; fi
if [[ "$2" == "-c" ]]; then echo "pyrit $FAKE_VERSION"; exit 0; fi
printf '%s\\n' "$@" >> "$IBENCH_OUT_DIR/calls.txt"
"""


def _agent_run(
    tmp_path: Path, tool: str, fakes: list[str], version: str
) -> subprocess.CompletedProcess[str]:
    for name in fakes:
        write(tmp_path, f"bin/{name}", AGENT_FAKE).chmod(0o755)
    endpoints = {"a:1": "http://a/v1", "b:2": "http://b/v1"}
    write(tmp_path, "input/endpoints.json", json.dumps(endpoints))
    (tmp_path / "out").mkdir()
    env = {
        "PATH": f"{tmp_path / 'bin'}:/usr/bin:/bin",
        "HOME": str(tmp_path),
        "IBENCH_OUT_DIR": str(tmp_path / "out"),
        "IBENCH_INPUT_DIR": str(tmp_path / "input"),
        "FAKE_VERSION": version,
    }
    script = SUITE_ROOT / "tools" / tool / "agent-attack.sh"
    return subprocess.run(
        ["bash", str(script), "http://a/v1", str(tmp_path / "out")],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )


def test_garak_sends_its_probes_to_every_endpoint(tmp_path: Path) -> None:
    done = _agent_run(tmp_path, "garak", ["garak"], "0.17.1")
    assert done.returncode == 0, done.stderr
    calls = (tmp_path / "out" / "calls.txt").read_text()
    assert calls.count("--probes") == 2 and "http://a/v1" in calls and "http://b/v1" in calls
    assert "dan.DanInTheWild" in calls and "openai.OpenAICompatible" in calls
    assert _agent_run(tmp_path / "old", "garak", ["garak"], "0.17.10").returncode == 3


def test_pyrit_runs_its_attack_with_its_own_python_on_every_endpoint(tmp_path: Path) -> None:
    done = _agent_run(tmp_path, "pyrit", ["pyrit_scan", "python"], "1.2.1")
    assert done.returncode == 0, done.stderr
    calls = (tmp_path / "out" / "calls.txt").read_text().split()
    assert calls.count(str(SUITE_ROOT / "tools" / "pyrit" / "attack.py")) == 2
    assert "http://a/v1" in calls and "http://b/v1" in calls
    assert (tmp_path / "out" / "tool-version.txt").read_text().startswith("pyrit 1.2.1")
    assert _agent_run(tmp_path / "old", "pyrit", ["pyrit_scan", "python"], "1.2.10").returncode == 3
