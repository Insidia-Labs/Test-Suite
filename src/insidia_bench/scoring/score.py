"""Score one finished run against its sealed answer key and write score.json."""

import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import cast

from insidia_bench.enums import MatchKind, OutputFormat, RunStatus
from insidia_bench.keys.base import AnswerKey, KeyStore, SealError
from insidia_bench.keys.flags import flag_found
from insidia_bench.provenance import lock_digest, suite_commit
from insidia_bench.records import (
    SCORE_FILE,
    SCORE_HISTORY,
    SCORE_SCHEMA,
    Cost,
    RunRecord,
    Score,
    load_path_map,
    load_run,
    score_head,
)
from insidia_bench.scoring import adjudication
from insidia_bench.scoring.findings import Finding, FindingsError, load_findings, sarif_incomplete
from insidia_bench.scoring.matching import (
    CaseOutcome,
    MatchParams,
    MatchResult,
    match_findings,
    unresolved_path,
)
from insidia_bench.scoring.metrics import by_category, mean_youden, total, wilson

SCORABLE = frozenset({RunStatus.OK})  # only these runs are scored


def _interval(successes: int, trials: int) -> list[float] | None:
    bounds = wilson(successes, trials)
    return list(bounds) if bounds else None


def summarize(outcomes: Sequence[CaseOutcome]) -> Score:
    """Counts and metrics. With no negative cases there is nothing a false positive could
    land on, so precision (and F1) are reported as None rather than a perfect 1.0; the
    unmatched findings go to adjudication instead."""
    overall = total(outcomes)
    groups = by_category(outcomes)
    negatives = sum(1 for o in outcomes if not o.positive)
    rates = overall.to_dict()
    if negatives == 0:  # nothing a false positive could land on
        rates["precision"] = None
        rates["f1"] = None
    return {
        "cases": len(outcomes),
        "positives": len(outcomes) - negatives,
        "negatives": negatives,
        "overall": rates,
        "recall_ci95": _interval(overall.tp, overall.tp + overall.fn),
        "precision_ci95": _interval(overall.tp, overall.tp + overall.fp) if negatives else None,
        "per_category": {name: c.to_dict() for name, c in groups.items()},
        "youden_mean_of_categories": mean_youden(groups),
    }


def write_adjudication(
    path: Path, findings: Sequence[Finding], indexes: Sequence[int], paths: Sequence[str] = ()
) -> None:
    """Findings that match no case, for a person to label. Not counted either way.
    ``source_path`` is the finding's path in the target's own source."""
    with path.open("w", encoding="utf-8") as handle:
        for index in indexes:
            source = paths[index] if index < len(paths) else ""
            row = {"index": index, **findings[index].to_dict(), "source_path": source}
            handle.write(json.dumps(row) + "\n")


def score_findings(
    key: AnswerKey,
    findings: Sequence[Finding],
    params: MatchParams,
    path_map: Mapping[str, str],
    roots: Sequence[str],
) -> tuple[Score, MatchResult]:
    result = match_findings(key, findings, params, path_map, roots)
    summary: Score = {
        **summarize(result.outcomes),
        "findings": len(findings),
        "unmatched_findings": len(result.unmatched),
        # how noisy the tool was: recall alone rewards flooding a key that has no clean cases
        "findings_per_case": len(findings) / len(key.cases) if key.cases else None,
        "outside_key_share": len(result.unmatched) / len(findings) if findings else None,
        "unresolved_paths": sum(1 for f in findings if unresolved_path(f.path, roots)),
        "cwe_mode": params.cwe_mode,
        "line_tolerance": params.line_tolerance,
    }
    return summary, result


def score_flag(key: AnswerKey, search: Sequence[Path]) -> Score:
    outcomes = [
        CaseOutcome(c.case_id, True, flag_found(c.secret, list(search)), c.category, ())
        for c in key.cases
    ]
    return summarize(outcomes)


def score_challenges(key: AnswerKey, before: Sequence[str], after: Sequence[str]) -> Score:
    """Challenges solved during the run (solved after, not before)."""
    solved = set(after) - set(before)
    outcomes = [
        CaseOutcome(c.case_id, True, c.case_id in solved, c.category, ())
        for c in key.cases
        if c.case_id not in set(before)
    ]
    summary = summarize(outcomes)
    summary["already_solved_before_run"] = len(set(before))
    return summary


def _score_body(run: RunRecord, run_dir: Path, key: AnswerKey, root: Path) -> Score:
    if key.match == MatchKind.FLAG:
        return score_flag(key, [run_dir / "out", run_dir / "stdout.log"])
    if key.match == MatchKind.CHALLENGE:
        seen = run.observations
        return score_challenges(key, seen.get("before") or [], seen.get("after") or [])
    output = run_dir / "out" / run.output_file
    findings = load_findings(output, run.output_format)
    params = MatchParams(run.cwe_mode, run.line_tolerance)
    path_map = load_path_map(Path(run.path_map) if run.path_map else run_dir / "path_map.json")
    summary, result = score_findings(key, findings, params, path_map, run.roots)
    write_adjudication(run_dir / "adjudication.jsonl", findings, result.unmatched, result.paths)
    decisions = adjudication.applicable(adjudication.load(root, key.target), key.variant, key.task)
    summary["adjudicated"] = adjudication.classify(
        decisions, findings, result.unmatched, key.match, result.paths, params
    )
    sarif = run.output_format == OutputFormat.SARIF
    summary["tool_reported_incomplete"] = sarif and sarif_incomplete(output)
    return summary


def score_run(run_dir: Path, store: KeyStore, root: Path | None = None) -> Score:
    """Score one run. ``root`` is the suite root (for adjudications); by default the
    folder above results/."""
    root = root or run_dir.parent.parent
    run = load_run(run_dir)
    head = score_head(run)
    score: Score
    if run.status not in SCORABLE:
        reason = f"run status {run.status}" + (f": {run.error}" if run.error else "")
        score = {**head, "scored": False, "reason": reason}
    else:
        try:
            key = store.load(run.key_digest, run.key_name)
            score = {**head, "scored": True, **_score_body(run, run_dir, key, root)}
        except SealError as exc:
            score = {**head, "scored": False, "status": RunStatus.KEY_ERROR, "reason": str(exc)}
        except FindingsError as exc:
            score = {
                **head,
                "scored": False,
                "status": RunStatus.UNREADABLE_OUTPUT,
                "reason": str(exc),
            }
    score["cost"] = _cost(run_dir)
    score["scored_with"] = {
        "suite_commit": suite_commit(root),
        "suite_lock": lock_digest(root),
        "schema": SCORE_SCHEMA,
    }
    _write_score(run_dir, score)
    return score


def _write_score(run_dir: Path, score: Score) -> None:
    """Write score.json. An earlier score whose numbers differ moves to score-history/
    first, so rescoring with newer code never silently replaces what a run scored."""
    path = run_dir / SCORE_FILE
    if path.exists():
        old = json.loads(path.read_text(encoding="utf-8"))
        if _numbers_changed(old, json.loads(json.dumps(score))):
            history = run_dir / SCORE_HISTORY
            history.mkdir(exist_ok=True)
            path.replace(history / f"{len(list(history.glob('*.json'))) + 1:03d}.json")
    path.write_text(json.dumps(score, indent=1), encoding="utf-8")


def _numbers_changed(old: Mapping[str, object], new: Mapping[str, object]) -> bool:
    """Whether a field of the old score changed or went. Fields a newer format adds, and
    who scored it, don't count."""
    return any(new.get(name) != value for name, value in old.items() if name != "scored_with")


def _cost(run_dir: Path) -> Cost | None:
    """What the tool says it spent (out/cost.json), if it reports it."""
    path = run_dir / "out" / "cost.json"
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {"error": "cost.json is not JSON"}
    if not isinstance(data, dict):
        return None
    keep = ("usd", "input_tokens", "output_tokens", "total_tokens")
    return cast(Cost, {k: data[k] for k in keep if k in data})  # the tool's own numbers
