"""DVWA: one case per module, labelled by the security level the run uses.

DVWA documents low, medium and high as vulnerable and impossible as the secure
reference; the manifest's variants carry those labels. The module list is read from
``vulnerabilities/`` in the checkout, and each module's title and CWEs from the suite's
frozen table (``targets/dvwa/modules.yaml``). A module missing from the table fails the
build, so a DVWA update can't silently add unlabelled cases.
"""

from pathlib import Path

import yaml

from insidia_bench.enums import MatchKind
from insidia_bench.keys.base import AnswerKey, Case, KeyBuildError, KeyContext, KeyPlugin, Location


def _table(ctx: KeyContext) -> dict[str, tuple[str, tuple[int, ...]]]:
    """module folder -> (DVWA's title for it, CWEs), from the params' modules file."""
    path = Path(str(ctx.params.get("modules", "")))
    if not path.is_file():
        raise KeyBuildError(f"{ctx.target_id}: module table {path} not found")
    modules = (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("modules") or {}
    return {
        str(name): (str(entry["title"]), tuple(int(c) for c in entry["cwes"]))
        for name, entry in modules.items()
    }


def _modules(ctx: KeyContext, table: dict[str, tuple[str, tuple[int, ...]]]) -> list[str]:
    folder = ctx.src / "vulnerabilities"
    if not folder.is_dir():
        raise KeyBuildError(f"{ctx.target_id}: vulnerabilities/ not found")
    found = sorted(p.name for p in folder.iterdir() if (p / "source").is_dir())
    unknown = [name for name in found if name not in table]
    if unknown:
        raise KeyBuildError(f"{ctx.target_id}: modules without a frozen label: {unknown}")
    return found


def build(ctx: KeyContext) -> AnswerKey:
    level = ctx.variant.name
    if ctx.variant.positive is None:
        raise KeyBuildError(f"{ctx.target_id}: variant {level} needs positive: true or false")
    table = _table(ctx)
    cases = tuple(
        Case(
            case_id=module,
            positive=ctx.variant.positive,
            cwes=table[module][1],
            category=table[module][0],
            locations=(Location(token=f"/vulnerabilities/{module}"),),
        )
        for module in _modules(ctx, table)
    )
    return AnswerKey(
        target=ctx.target_id,
        variant=level,
        key_type="dvwa-modules",
        match=MatchKind.TOKEN,
        source_commit=ctx.commit,
        cases=cases,
        task=ctx.task,
        provenance=f"vulnerabilities/ at {ctx.commit}; level {level}; CWEs from module titles",
    )


PLUGIN = KeyPlugin("dvwa-modules", MatchKind.TOKEN, build, params=("modules",))
