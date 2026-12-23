"""Run a profile's plan in parallel, and pick up where an interrupted run stopped.

Every planned run (target, mode, variant, task, repeat number) gets a line in a ledger,
``results/profile-<profile>-<tool>.jsonl``. With ``resume``, runs whose last ledger
line is scored are skipped; anything else (crashed, unscored, never started) runs
again. Runs that raise before the tool starts are recorded too, with the reason.
"""

import fcntl
import json
import logging
import random
import threading
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TypedDict

from insidia_bench.catalog.load import Catalog
from insidia_bench.catalog.models import Profile
from insidia_bench.enums import RunStatus
from insidia_bench.keys import REGISTRY
from insidia_bench.paths import SuitePaths
from insidia_bench.records import Score
from insidia_bench.setup.fetch import fetch


@dataclass(frozen=True)
class PlanItem:
    target: str
    mode: str
    variant: str
    task: str
    repeat: int

    @property
    def item_id(self) -> str:
        return f"{self.target}|{self.mode}|{self.variant}|{self.task}|{self.repeat}"


def plan(
    profile: Profile, catalog: Catalog, seed_tasks: Mapping[str, list[str]]
) -> list[tuple[str, str, str, str]]:
    """(target, mode, variant, task) for every run in a profile, in a fixed order."""
    plan = []
    for entry in profile.entries:
        target = catalog.targets[entry.target]
        ev = target.evaluation(entry.mode)
        variants = entry.variants or tuple(v.name for v in ev.variants)
        tasks: list[str] = list(entry.tasks) or seed_tasks.get(entry.target, [""])
        if entry.sample and len(tasks) > entry.sample:
            tasks = sorted(random.Random(entry.seed).sample(tasks, entry.sample))
        plan += [(entry.target, entry.mode.value, v, t) for v in variants for t in tasks]
    return plan


def task_ids(profile: Profile, catalog: Catalog, paths: SuitePaths) -> dict[str, list[str]]:
    """All task ids of the multi-task targets a profile uses (fetches their metadata)."""
    found: dict[str, list[str]] = {}
    for entry in profile.entries:
        target = catalog.targets[entry.target]
        plugin = REGISTRY.get(target.evaluation(entry.mode).key)
        if entry.tasks or plugin is None or plugin.tasks is None or entry.target in found:
            continue
        src = fetch(target.source, paths.source_dir(target.source))
        found[entry.target] = [t.task_id for t in plugin.tasks(src)]
    return found


def expand(plan: Sequence[tuple[str, str, str, str]], repeats: int) -> list[PlanItem]:
    return [PlanItem(t, m, v, k, r) for t, m, v, k in plan for r in range(1, repeats + 1)]


log = logging.getLogger(__name__)


class Outcome(TypedDict, total=False):
    """One line of a profile's ledger: what happened to one planned run."""

    item: str
    at: str
    tool_version: str  # the stamp the run was made under: a different one reruns it
    suite_lock: str
    run_id: str | None
    status: str | None
    scored: bool | None
    reason: str | None


class Ledger:
    """Append-only JSON lines, safe to write from several threads and processes. Every line
    carries the stamp (the tool's version and the lock file's digest) it was run under."""

    def __init__(self, path: Path, stamp: Mapping[str, str]) -> None:
        self.path = path
        self.stamp = dict(stamp)
        self._lock = threading.Lock()

    def entries(self) -> dict[str, Outcome]:
        """The last outcome recorded for each plan item."""
        if not self.path.exists():
            return {}
        last: dict[str, Outcome] = {}
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                entry = json.loads(line)
                last[str(entry["item"])] = entry
        return last

    def record(self, item: PlanItem, outcome: Outcome) -> None:
        line = json.dumps(
            {
                "item": item.item_id,
                "at": datetime.now(UTC).isoformat(timespec="seconds"),
                **self.stamp,
                **outcome,
            }
        )
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock, self.path.open("a", encoding="utf-8") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            handle.write(line + "\n")


def pending(items: Sequence[PlanItem], ledger: Ledger, resume: bool) -> list[PlanItem]:
    if not resume:
        return list(items)

    def current(entry: Mapping[str, object]) -> bool:
        return all(entry.get(name) == value for name, value in ledger.stamp.items())

    done = {k for k, v in ledger.entries().items() if v.get("scored") and current(v)}
    return [item for item in items if item.item_id not in done]


RunOne = Callable[[PlanItem], Score]
Report = Callable[[PlanItem, Outcome], None]


def _attempt(item: PlanItem, run_one: RunOne) -> Outcome:
    try:
        score = run_one(item)
    except Exception as exc:  # one failed run must not stop the profile; it is recorded
        log.exception("harness error in %s", item.item_id)
        return {
            "scored": False,
            "status": RunStatus.HARNESS_ERROR,
            "reason": f"{type(exc).__name__}: {exc}",
        }
    return {
        "run_id": score.get("run_id"),
        "status": score.get("status"),
        "scored": score.get("scored"),
        "reason": score.get("reason"),
    }


def run(
    items: Sequence[PlanItem],
    run_one: RunOne,
    ledger: Ledger,
    jobs: int = 1,
    report: Report | None = None,
) -> dict[str, int]:
    """Run every item (``jobs`` at a time); returns counts of scored and not scored."""
    counts = {"scored": 0, "not_scored": 0}
    with ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        futures = {pool.submit(_attempt, item, run_one): item for item in items}
        for future in as_completed(futures):
            item, outcome = futures[future], future.result()
            ledger.record(item, outcome)
            counts["scored" if outcome.get("scored") else "not_scored"] += 1
            if report:
                report(item, outcome)
    return counts
