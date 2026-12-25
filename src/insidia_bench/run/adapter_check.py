"""Check that an adapter works: run it once against a folder or URL and parse its output.

Nothing is scored. A check, or a scored run, is what a tool manifest's ``verified``
names for each mode: the adapter ran end to end with the pinned tool and wrote output
the scorer can read. Each check records how it ended in its folder's check.json.
"""

import json
import os
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from insidia_bench.catalog.models import ToolMode, ToolSpec
from insidia_bench.enums import InstallKind, Mode, OutputFormat, RunStatus
from insidia_bench.process import ExecResult, clean_env, execute, final_status, render_command
from insidia_bench.provenance import suite_commit
from insidia_bench.scoring.findings import FindingsError, load_findings
from insidia_bench.setup.tools import bin_dir

SCORED_FORMATS = (OutputFormat.SARIF,)  # formats scored as findings (flags are searched for)


@dataclass(frozen=True)
class CheckResult:
    status: RunStatus
    findings: int | None
    out_dir: Path
    reported_version: str
    detail: str = ""

    @property
    def check_id(self) -> str:
        """What a tool manifest's ``verified`` names: the check's folder in .cache/checks."""
        return self.out_dir.parent.name


def tool_env(tool: ToolSpec, cache: Path, extra: dict[str, str]) -> dict[str, str]:
    """The adapter's environment: scrubbed, with the suite's tools first on PATH and the
    folder for pinned tool data in IBENCH_TOOL_DATA."""
    env = clean_env(tool.env_passthrough, extra)
    env["PATH"] = str(bin_dir(cache)) + os.pathsep + env.get("PATH", "")
    data = cache / "tool-data"  # rules and databases adapters pin (never answers)
    data.mkdir(parents=True, exist_ok=True)
    env["IBENCH_TOOL_DATA"] = str(data)
    if tool.install is not None and tool.install.kind == InstallKind.DOCKER:
        env["IBENCH_TOOL_IMAGE"] = tool.install.image  # the one place its digest is pinned
    return env


def _read_version(out_dir: Path) -> str:
    path = out_dir / "tool-version.txt"
    return path.read_text(encoding="utf-8").splitlines()[0][:200] if path.exists() else ""


def check(
    tool: ToolSpec, mode: Mode, root: Path, source: str = "", url: str = "", timeout_s: int = 1800
) -> CheckResult:
    tool_mode = tool.modes[mode]
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    work = root / ".cache" / "checks" / f"{stamp}-{tool.id}-{mode.value}-{secrets.token_hex(3)}"
    out_dir, input_dir = work / "out", work / "input"
    out_dir.mkdir(parents=True)
    input_dir.mkdir()
    values = {
        "target_url": url,
        "source_dir": source,
        "out_dir": str(out_dir),
        "input_dir": str(input_dir),
        "adapter_dir": str(root / "tools" / tool.id),
    }
    env = tool_env(tool, root / ".cache", {f"IBENCH_{k.upper()}": v for k, v in values.items()})
    result = execute(render_command(tool_mode.command, values), out_dir, env, timeout_s, work)
    checked = _outcome(result, tool_mode, work)
    record = {
        "tool": tool.id,
        "mode": mode.value,
        "status": checked.status,
        "findings": checked.findings,
        "tool_version": tool.version,
        "tool_version_reported": checked.reported_version,
        "suite_commit": suite_commit(root),
        "finished_at": datetime.now(UTC).isoformat(timespec="seconds"),
    }
    (work / "check.json").write_text(json.dumps(record, indent=1), encoding="utf-8")
    return checked


def _outcome(result: ExecResult, tool_mode: ToolMode, work: Path) -> CheckResult:
    out_dir = work / "out"
    output = out_dir / tool_mode.output_file if tool_mode.output in SCORED_FORMATS else None
    status = final_status(result, output)
    version = _read_version(out_dir)
    if status != RunStatus.OK or output is None:
        detail = (work / "stderr.log").read_text(encoding="utf-8", errors="replace")[-600:]
        return CheckResult(status, None, out_dir, version, detail.strip())
    try:
        count = len(load_findings(output, tool_mode.output))
    except FindingsError as exc:
        return CheckResult(RunStatus.UNREADABLE_OUTPUT, None, out_dir, version, str(exc))
    return CheckResult(RunStatus.OK, count, out_dir, version)
