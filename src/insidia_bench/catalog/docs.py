"""The parts of the docs that are facts about the catalog, written from it so they can't
drift: the status block in README.md, the target table in docs/TARGETS.md and what each
unscored evaluation still needs in docs/ROADMAP.md.

``ibench docs`` writes them; ``ibench docs --check`` (run in CI) fails when they are out
of date, the same way ``ibench lock --check`` does for pins.
"""

from collections import Counter
from collections.abc import Iterable
from pathlib import Path

from insidia_bench.catalog.load import Catalog
from insidia_bench.catalog.models import Evaluation, TargetSpec, ToolMode, speaks
from insidia_bench.catalog.validate import LIVE_MODES
from insidia_bench.enums import Integration, Mode, ToolStatus
from insidia_bench.keys import REGISTRY, UPSTREAM_KEYS

README = "README.md"
TARGETS = "docs/TARGETS.md"
ROADMAP = "docs/ROADMAP.md"
STATUS_START = "<!-- status: written by `ibench docs` from the catalog -->"
STATUS_END = "<!-- end of status -->"


def _names(names: list[str]) -> str:
    ordered = sorted(names, key=str.lower)
    return ordered[0] if len(ordered) == 1 else ", ".join(ordered[:-1]) + " and " + ordered[-1]


def _ready(catalog: Catalog) -> list[tuple[Mode, ToolMode]]:
    """Every adapter of every available tool."""
    tools = catalog.tools.values()
    return [(m, tm) for t in tools if t.status == ToolStatus.AVAILABLE for m, tm in t.modes.items()]


def _scorable(ev: Evaluation, ready: list[tuple[Mode, ToolMode]]) -> bool:
    """A tool has an adapter for the mode and can reach the target (its interface)."""
    return any(mode == ev.mode and speaks(tool_mode, ev) for mode, tool_mode in ready)


def _listing(pairs: Iterable[tuple[TargetSpec, Evaluation]]) -> list[str]:
    """One "Target (mode, mode)" per target."""
    modes: dict[str, list[str]] = {}
    for target, ev in pairs:
        modes.setdefault(target.name, []).append(str(ev.mode))
    return [f"{name} ({', '.join(found)})" for name, found in modes.items()]


def status(catalog: Catalog) -> str:
    """The README's status block: what can be scored today, then everything else."""
    ready = _ready(catalog)
    pairs = [(t, ev) for t in catalog.targets.values() for ev in t.evaluations]
    native = [(t, ev) for t, ev in pairs if ev.integration == Integration.NATIVE]
    scorable = [(t, ev) for t, ev in native if _scorable(ev, ready)]
    waiting = [(t, ev) for t, ev in native if not _scorable(ev, ready)]
    count = Counter(ev.integration for _, ev in pairs)
    tools = catalog.tools.values()
    ready = [t.name for t in tools if t.status == ToolStatus.AVAILABLE and t.modes]
    lines = [
        f"- **{len(scorable)} evaluations can be scored today**, on"
        f" {len({t.id for t, _ in scorable})} targets: {_names(_listing(scorable))}. Each is"
        " `native` (this harness fetches the target, seals the answer key, runs the tool"
        " and scores it) and has at least one tool with an adapter that can reach it.",
    ]
    if waiting:
        verb, their = ("is", "its") if len(waiting) == 1 else ("are", "their")
        lines.append(
            f"- **{len(waiting)} more {verb} native, but no tool has an adapter for"
            f" {their} mode, or that speaks {their} interface, yet**: {_names(_listing(waiting))}."
        )
    lines += [
        f"- **{len(catalog.targets)} targets** are pinned in all, in five levels (L0 smoke to"
        f" L4 expert), each to a commit or an archive SHA-256 ([{TARGETS}]({TARGETS})). Their"
        f" {count[Integration.BRIDGE]} `bridge` evaluations (the benchmark's own grader,"
        f" results imported) and {count[Integration.PLANNED]} `planned` ones (described, no"
        f" scorer yet) aren't scored here yet; [{ROADMAP}]({ROADMAP}) lists what each still"
        " needs.",
    ]
    described = [t.name for t in tools if t.name not in ready]
    rest = f"; {_names(described)} are described but have no adapter yet" if described else ""
    lines.append(f"- **{len(catalog.tools)} tools**: {_names(ready)} have adapters{rest}.")
    return "\n".join(lines)


def _planned_needs(target: TargetSpec, ev: Evaluation) -> list[str]:
    if ev.key not in REGISTRY:
        return [f"an answer-key plugin (`{ev.key}`)"]
    missing = [name for name in REGISTRY[ev.key].params if name not in ev.params]
    needs = [f"the answers its `{ev.key}` key reads (`{name}`)" for name in missing]
    if ev.mode in LIVE_MODES and target.runtime is None:
        needs.append("a pinned runtime (compose file) to start it")
    return needs


def _needs(target: TargetSpec, ev: Evaluation, ready: list[tuple[Mode, ToolMode]]) -> str:
    """What an evaluation still needs before this harness can score it."""
    needs = []
    if ev.integration == Integration.BRIDGE:
        needs.append(
            f"a run of {target.name}'s own harness, imported with `ibench import-upstream`"
        )
        if ev.key not in UPSTREAM_KEYS:
            needs.append(f"an importer for its results (`{ev.key}`)")
    elif ev.integration == Integration.PLANNED:
        needs += _planned_needs(target, ev)
    if not any(mode == ev.mode for mode, _ in ready):
        needs.append(f"a tool with an adapter for `{ev.mode}`")
    elif not _scorable(ev, ready):
        needs.append(f"a tool that speaks `{ev.interface}`")
    text = "; ".join(needs or ["a checked end-to-end run, then `native`"])
    if ev.notes and ev.integration != Integration.NATIVE:  # a native one's notes are usage
        text += f". {ev.notes}"
    return text.replace("|", "\\|")


def roadmap_page(catalog: Catalog) -> str:
    """docs/ROADMAP.md, whole: every evaluation this harness can't score yet."""
    ready = _ready(catalog)
    targets = sorted(catalog.targets.values(), key=lambda t: (t.level, t.name.lower()))
    sections = [
        ("Native, waiting for a tool", Integration.NATIVE),
        ("Bridge: scored by the benchmark's own grader", Integration.BRIDGE),
        ("Planned: described, no scorer yet", Integration.PLANNED),
    ]
    lines = [
        "# Roadmap",
        "",
        "Written by `ibench docs` from the catalog. These evaluations are pinned and"
        " described, but this harness can't score them yet; the README's status counts"
        " only what it can. Integration kinds are defined in"
        " [METHODOLOGY.md](../METHODOLOGY.md).",
    ]
    for title, kind in sections:
        rows = [
            f"| {t.level} | {_link(t)} | {ev.mode} | {_needs(t, ev, ready)} |"
            for t in targets
            for ev in t.evaluations
            if ev.integration == kind and (kind != Integration.NATIVE or not _scorable(ev, ready))
        ]
        if rows:
            lines += ["", f"## {title}", "", "| Level | Target | Mode | Still needs |"]
            lines += ["|---|---|---|---|", *rows]
    return "\n".join([*lines, ""])


def _link(target: TargetSpec) -> str:
    return f"[{target.name}]({target.homepage})" if target.homepage else target.name


def _target_row(target: TargetSpec) -> str:
    link = _link(target)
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
    return {
        README: _readme(root, catalog),
        TARGETS: targets_page(catalog),
        ROADMAP: roadmap_page(catalog),
    }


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
