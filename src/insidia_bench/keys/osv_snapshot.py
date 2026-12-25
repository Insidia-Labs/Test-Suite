"""SCA keys from a committed OSV snapshot (``scripts/osv_snapshot.py``).

OSV has no versions, so the advisories affecting a target's exact pins were taken once,
dated and committed next to the manifest: one case per vulnerability of each pinned
dependency, in the file that pins it, with every id OSV knows it by (CVE, GHSA, PYSEC).
Every case is vulnerable; there are no clean cases, so recall is reported with how
noisy the tool was. Format: see the script.
"""

import json
from pathlib import Path
from typing import Any

from insidia_bench.enums import MatchKind
from insidia_bench.keys.base import AnswerKey, Case, KeyBuildError, KeyContext, KeyPlugin, Location


def _case(item: dict[str, Any]) -> Case:
    ids = [str(i) for i in item["ids"]]
    return Case(
        case_id=f"{item['file']}:{item['package']}@{item['version']}:{ids[0]}",
        positive=True,
        cwes=tuple(int(c) for c in item["cwes"]),
        locations=tuple(Location(path=str(item["file"]), token=i) for i in ids),
        category=str(item["package"]),
    )


def build(ctx: KeyContext) -> AnswerKey:
    path = Path(str(ctx.params["snapshot"]))
    data = json.loads(path.read_text(encoding="utf-8"))
    if data["commit"] != ctx.commit:
        raise KeyBuildError(f"{path.name} was taken at another commit ({data['commit'][:12]})")
    cases = tuple(_case(item) for item in data["cases"])
    return AnswerKey(
        ctx.target_id,
        ctx.variant.name,
        "osv-snapshot",
        MatchKind.ADVISORY,
        ctx.commit,
        cases,
        provenance=f"{data['source']}, taken {data['taken']}",
    )


PLUGIN = KeyPlugin("osv-snapshot", MatchKind.ADVISORY, build, params=("snapshot",))
