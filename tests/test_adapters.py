"""Adapters keep the contract in ADAPTERS.md: refuse an unpinned tool version, exit 0 only
when the tool finished, and leave the output the manifest names.

Each adapter runs against a fake of its tool, so these tests need no tool installed. The
adapters left out need the network (Nuclei's templates), Docker (ZAP) or Argus's own
scan layout; shellcheck still covers them in CI.
"""

import importlib.util
import json
import re
import subprocess
from pathlib import Path
from types import ModuleType

import pytest

from conftest import SUITE_ROOT, write
from itsuite.catalog import load_catalog
from itsuite.enums import Mode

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
    return SUITE_ROOT / "adapters" / tool / f"{mode.value}.sh"


def _pinned(script: Path) -> tuple[str, str]:
    """(command, version) from the adapter's own require_version line."""
    found = re.search(r'require_version (\S+) "([^"]+)"', script.read_text())
    assert found, script
    return found.group(1), found.group(2)


def _run(
    tmp_path: Path, tool: str, mode: Mode, version: str = "", code: int = 0
) -> subprocess.CompletedProcess[str]:
    script = _script(tool, mode)
    command, pinned = _pinned(script)
    fake = write(tmp_path, f"bin/{command}", FAKE_TOOL)
    fake.chmod(0o755)
    src, out = tmp_path / "src", tmp_path / "out"
    src.mkdir(exist_ok=True)
    out.mkdir(exist_ok=True)
    env = {
        "PATH": f"{fake.parent}:/usr/bin:/bin",
        "HOME": str(tmp_path),
        "ITS_OUT_DIR": str(out),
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
    plan = _helper("adapters/zap/plan.py").plan
    write(tmp_path, "auth.json", json.dumps({"openapi_url": "http://t/openapi.json"}))
    jobs = plan("http://t/", 3600, str(tmp_path))["jobs"]
    assert [j["type"] for j in jobs][:2] == ["openapi", "spider"]
    assert jobs[3]["parameters"]["maxScanDurationInMins"] == 27  # (60 - 5) // 2
    assert plan("http://t/", 60, "")["jobs"][0]["type"] == "spider"


def test_argus_config_authorizes_only_the_lab_host_and_sends_cookies(tmp_path: Path) -> None:
    config = _helper("adapters/argus/config.py").config
    write(tmp_path, "auth.json", json.dumps({"cookies": {"PHPSESSID": "abc"}}))
    text = config("http://its-gateway-web-80/", "web", "GET", str(tmp_path))
    assert 'host: "its-gateway-web-80"\n    authorized: true' in text
    assert 'Cookie: "PHPSESSID=abc"' in text and "method: GET" in text
    assert "authorized" not in config("http://127.0.0.1:9/", "api", "POST", "")


@pytest.mark.parametrize(("status", "code"), [("complete", 0), ("error", 1)])
def test_argus_finished_reads_its_execution_status(tmp_path: Path, status: str, code: int) -> None:
    report = write(tmp_path, "scan.json", json.dumps({"execution_status": status}))
    helper = SUITE_ROOT / "adapters" / "argus" / "finished.py"
    done = subprocess.run(["python3", "-I", str(helper), str(report)], check=False)
    assert done.returncode == code
