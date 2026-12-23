"""What a run leaves behind: run.json says what ran, score.json how it scored.

The harness reads run.json back (to score and adjudicate), so it is a typed record whose
enums are parsed on load. score.json is a document for people and reports; its shape
depends on the kind of answer key, so it is typed as a TypedDict and stays plain JSON.
"""

import json
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, TypedDict

from insidia_bench.enums import Contamination, CweMode, Level, Mode, OutputFormat, RunStatus
from insidia_bench.scoring.metrics import Rates

RUN_FILE = "run.json"
SCORE_FILE = "score.json"
SCORE_HISTORY = "score-history"  # earlier scores a rescore replaced with different numbers
# Format versions, written into each file. Files from before versions were recorded are 1.
RUN_SCHEMA = 2  # 2: error, parallel_jobs, suite_commit, suite_lock
SCORE_SCHEMA = 2  # 2: scored_with, findings_per_case, outside_key_share


@dataclass(frozen=True)
class RunRecord:
    run_id: str
    tool: str
    tool_version: str
    target: str
    level: Level
    contamination: Contamination
    mode: Mode
    variant: str
    task: str
    status: RunStatus
    exit_code: int | None
    duration_s: float | None
    sealed: bool
    key_name: str
    key_digest: str
    source_commit: str
    output_format: OutputFormat
    output_file: str
    cwe_mode: CweMode
    line_tolerance: int
    roots: tuple[str, ...]  # the folders the tool saw the source in
    path_map: str  # harness-only file mapping view paths back to source paths
    observations: Mapping[str, Any]  # what the harness saw on a live target
    wall_seconds: int
    budget_usd: float
    budget_tokens: int
    tool_version_reported: str
    finished_at: str
    error: str = ""  # why a run that failed failed, when the harness knows
    parallel_jobs: int = 1  # runs sharing the machine with it: above 1, wall time isn't comparable
    suite_commit: str = ""  # the suite checkout it ran from ("-dirty": with uncommitted edits)
    suite_lock: str = ""  # suite.lock.json's digest: every pin and pinned answer key

    def write(self, run_dir: Path) -> None:
        document = {"schema": RUN_SCHEMA, **asdict(self)}
        (run_dir / RUN_FILE).write_text(json.dumps(document, indent=1), encoding="utf-8")


def load_run(run_dir: Path) -> RunRecord:
    data = json.loads((run_dir / RUN_FILE).read_text(encoding="utf-8"))
    data.pop("schema", None)  # loading fills what older files lack, so it's today's format
    fields: dict[str, Any] = {
        **data,
        "level": Level(data["level"]),
        "contamination": Contamination(data["contamination"]),
        "mode": Mode(data["mode"]),
        "status": RunStatus(data["status"]),
        "output_format": OutputFormat(data["output_format"]),
        "cwe_mode": CweMode(data["cwe_mode"]),
        "roots": tuple(data["roots"]),
    }
    return RunRecord(**fields)


class Adjudicated(TypedDict):
    """Findings outside the answer key that a person decided on, and those still open."""

    real: int
    not_real: int
    pending: int


class Cost(TypedDict, total=False):
    """What the tool says it spent (out/cost.json)."""

    usd: float
    input_tokens: int
    output_tokens: int
    total_tokens: int
    error: str


class ScoredWith(TypedDict):
    """What produced a score: the suite's commit and lock digest, and the file's format."""

    suite_commit: str
    suite_lock: str
    schema: int


class Score(TypedDict, total=False):
    # what ran, copied from run.json
    run_id: str
    tool: str
    tool_version: str
    tool_version_reported: str
    target: str
    mode: str
    variant: str
    task: str
    status: str
    sealed: bool
    contamination: str
    level: str
    duration_s: float | None
    key_name: str
    key_digest: str
    # whether it was scored, and if not, why
    scored: bool
    reason: str
    # the score
    cases: int
    positives: int
    negatives: int
    overall: Rates
    recall_ci95: list[float] | None
    precision_ci95: list[float] | None
    per_category: dict[str, Rates]
    youden_mean_of_categories: float | None
    findings: int
    unmatched_findings: int
    findings_per_case: float | None
    outside_key_share: float | None
    unresolved_paths: int
    cwe_mode: str
    line_tolerance: int
    adjudicated: Adjudicated
    tool_reported_incomplete: bool
    already_solved_before_run: int
    cost: Cost | None
    scored_with: ScoredWith


def score_head(run: RunRecord) -> Score:
    """The run.json fields every score.json repeats, so a report needs only score.json."""
    return {
        "run_id": run.run_id,
        "tool": run.tool,
        "tool_version": run.tool_version,
        "tool_version_reported": run.tool_version_reported,
        "target": run.target,
        "mode": run.mode,
        "variant": run.variant,
        "task": run.task,
        "status": run.status,
        "sealed": run.sealed,
        "contamination": run.contamination,
        "level": run.level,
        "duration_s": run.duration_s,
        "key_name": run.key_name,
        "key_digest": run.key_digest,
    }


def save_path_map(path_map: Mapping[str, str], path: Path) -> None:
    """The view -> source path map a run's view used; only renamed entries."""
    changed = {view: source for view, source in path_map.items() if view != source}
    path.write_text(json.dumps(changed, indent=1, sort_keys=True), encoding="utf-8")


def load_path_map(path: Path) -> dict[str, str]:
    if not path.exists():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    return {str(k): str(v) for k, v in data.items()}
