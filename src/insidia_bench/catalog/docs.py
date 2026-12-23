"""The parts of the docs that are facts about the catalog, written from it so they can't
drift: the status block in README.md and the target table in docs/TARGETS.md.

``ibench docs`` writes them; ``ibench docs --check`` (run in CI) fails when they are out
of date, the same way ``ibench lock --check`` does for pins.
"""

from collections import Counter
from pathlib import Path

from insidia_bench.catalog.load import Catalog
from insidia_bench.catalog.models import TargetSpec
from insidia_bench.enums import Integration, ToolStatus

README = "README.md"
TARGETS = "docs/TARGETS.md"
STATUS_START = "<!-- status: written by `ibench docs` from the catalog -->"
STATUS_END = "<!-- end of status -->"


def _names(names: list[str]) -> str:
    ordered = sorted(names, key=str.lower)
    return ordered[0] if len(ordered) == 1 else ", ".join(ordered[:-1]) + " and " + ordered[-1]


def status(catalog: Catalog) -> str:
    """The README's status block."""
    evaluations = [ev for t in catalog.targets.values() for ev in t.evaluations]
    count = Counter(ev.integration for ev in evaluations)
    tools = catalog.tools.values()
    ready = [t.name for t in tools if t.status == ToolStatus.AVAILABLE and t.modes]
    waiting = [t.name for t in tools if t.name not in ready]
    native = [
        f"{t.name} ({', '.join(modes)})"
        for t in catalog.targets.values()
        if (modes := [ev.mode for ev in t.evaluations if ev.integration == Integration.NATIVE])
    ]
    return "\n".join(
        [
            f"- **{len(catalog.targets)} targets** in five levels (L0 smoke to L4 expert), every"
            " one pinned to a commit or an archive SHA-256. The full list is in"
            f" [{TARGETS}]({TARGETS}).",
            f"- **{len(evaluations)} evaluations**: {count[Integration.NATIVE]} `native` (this"
            " harness fetches, seals the key, runs and scores), "
            f"{count[Integration.BRIDGE]} `bridge` (the benchmark's own grader; results are"
            f" imported) and {count[Integration.PLANNED]} `planned` (pinned and described, no"
            " scorer yet). `ibench validate` refuses a `native` claim without an answer-key"
            " plugin behind it.",
            f"- **{len(catalog.tools)} tools**: {_names(ready)} have adapters; {_names(waiting)}"
            " are described but have no adapter yet.",
            "",
            f"Native today: {_names(native)}.",
        ]
    )


def _target_row(target: TargetSpec) -> str:
    link = f"[{target.name}]({target.homepage})" if target.homepage else target.name
    modes = ", ".join(f"{ev.mode} ({ev.integration})" for ev in target.evaluations)
    archived = " (archived)" if target.archived else ""
    return f"| {target.level} | {link}{archived} | {modes} | {target.contamination} |"


def targets_page(catalog: Catalog) -> str:
    """docs/TARGETS.md, whole."""
    rows = sorted(catalog.targets.values(), key=lambda t: (t.level, t.name.lower()))
    return "\n".join(
        [
            "# Targets",
            "",
            "Written by `ibench docs` from `targets/*/target.yaml`; `uv run ibench list` shows"
            " the same live. Levels, integration and contamination are defined in"
            " [METHODOLOGY.md](../METHODOLOGY.md).",
            "",
            "| Level | Target | Modes (integration) | Contamination |",
            "|---|---|---|---|",
            *(_target_row(t) for t in rows),
            "",
        ]
    )


def _readme(root: Path, catalog: Catalog) -> str:
    text = (root / README).read_text(encoding="utf-8")
    head, start, rest = text.partition(STATUS_START)
    _, end, tail = rest.partition(STATUS_END)
    if not start or not end:
        raise ValueError(f"{README} has no status markers")
    return f"{head}{STATUS_START}\n{status(catalog)}\n{STATUS_END}{tail}"


def rendered(root: Path, catalog: Catalog) -> dict[str, str]:
    """Each written file, as it should read."""
    return {README: _readme(root, catalog), TARGETS: targets_page(catalog)}


def stale(root: Path, catalog: Catalog) -> list[str]:
    """The files whose written parts don't match the catalog."""
    return [
        name
        for name, text in rendered(root, catalog).items()
        if not (root / name).exists() or (root / name).read_text(encoding="utf-8") != text
    ]


def write(root: Path, catalog: Catalog) -> list[str]:
    """Write the stale files; returns their names."""
    changed = stale(root, catalog)
    for name, text in rendered(root, catalog).items():
        if name in changed:
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(text, encoding="utf-8")
    return changed
