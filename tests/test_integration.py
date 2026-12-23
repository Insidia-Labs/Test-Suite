"""Real runs: real targets, real tools, real Docker. Opt in with

    uv run ibench tools install bandit
    uv run pytest -m integration --no-cov

The unit tests fake Docker, git and every tool; these check the pieces fit together.
Each run gets its own suite root (results and sealed keys in a temporary folder) that
shares the real checkouts and installed tools, so nothing lands in results/.
"""

import re
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import SUITE_ROOT, write
from insidia_bench.catalog.load import load_catalog
from insidia_bench.catalog.models import ToolMode, ToolSpec
from insidia_bench.enums import Mode, OutputFormat
from insidia_bench.paths import SuitePaths
from insidia_bench.run.docker_ops import docker_available
from insidia_bench.run.pipeline import RunRequest, run

pytestmark = pytest.mark.integration
CATALOG = load_catalog(SUITE_ROOT)


@pytest.fixture
def suite(tmp_path: Path) -> SuitePaths:
    for name in ("targets", "tools", "models", "profiles"):
        (tmp_path / name).symlink_to(SUITE_ROOT / name)
    (tmp_path / ".cache").mkdir()
    for name in ("src", "tools", "prepared"):
        (SUITE_ROOT / ".cache" / name).mkdir(parents=True, exist_ok=True)
        (tmp_path / ".cache" / name).symlink_to(SUITE_ROOT / ".cache" / name)
    return SuitePaths(tmp_path)


def test_bandit_reproduces_its_published_owasp_benchmark_python_score(suite: SuitePaths) -> None:
    if not (SUITE_ROOT / ".cache" / "tools" / "bin" / "bandit").exists():
        pytest.skip("install it first: uv run ibench tools install bandit")
    request = RunRequest(
        CATALOG.tools["bandit"], CATALOG.targets["owasp-benchmark-python"], Mode.SAST
    )
    score = run(request, suite)
    assert score.get("scored") is True, score.get("reason")
    rates = score["overall"]
    # Bandit 1.9.4 and the benchmark are both pinned, so the README's numbers must hold.
    assert (score["cases"], rates["tp"], rates["fp"]) == (1230, 179, 25)


# Fetches the target through the URL the harness gives it and writes an empty SARIF.
PROBE = """
import json, pathlib, sys, urllib.request
url, out = sys.argv[1], pathlib.Path(sys.argv[2])
with urllib.request.urlopen(url, timeout=30) as response:
    (out / "status.txt").write_text(str(response.status))
(out / "results.sarif").write_text(json.dumps({"version": "2.1.0", "runs": []}))
"""


def test_a_live_target_starts_isolated_answers_and_is_torn_down(
    suite: SuitePaths, tmp_path: Path
) -> None:
    if not docker_available():
        pytest.skip("needs a Docker daemon")
    probe = write(tmp_path, "probe.py", PROBE)
    command = f"{sys.executable} {probe} {{target_url}} {{out_dir}}"
    tool = ToolSpec(
        "probe", "Probe", "1", "s", "MIT", {Mode.DAST: ToolMode(command, OutputFormat.SARIF)}
    )
    request = RunRequest(tool, CATALOG.targets["vampi"], Mode.DAST, variant="vulnerable")
    score = run(request, suite)
    assert score.get("status") == "ok", score
    run_dir = suite.results / str(score["run_id"])
    assert (run_dir / "out" / "status.txt").read_text() == "200"
    # VAmPI lists nine vulnerabilities; an empty SARIF finds none of them.
    assert score["cases"] == 9 and score["overall"]["tp"] == 0
    left = subprocess.run(
        [
            "docker",
            "ps",
            "-aq",
            "--filter",
            f"label=com.docker.compose.project={_project(run_dir)}",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert left.stdout.strip() == "", "the target's containers were not removed"


def _project(run_dir: Path) -> str:
    """The compose project name the harness gives a run's target (pipeline._start_live)."""
    return "ibench-" + re.sub(r"[^a-z0-9]+", "-", run_dir.name.lower())[-40:].strip("-")
