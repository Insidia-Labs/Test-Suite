"""The answer-key digests ``ibench lock --keys`` pins: every key, flag keys aside, that the
sources already fetched can build, built exactly as a run builds it. A key whose source
isn't fetched is skipped and keeps whatever pin it had."""

from collections.abc import Iterable
from pathlib import Path

from insidia_bench.catalog.models import Evaluation, Source, TargetSpec
from insidia_bench.enums import Integration, MatchKind
from insidia_bench.keys import plugin as key_plugin
from insidia_bench.keys.base import Task, digest
from insidia_bench.paths import SuitePaths
from insidia_bench.run.pipeline import RunError, code_dir, key_context
from insidia_bench.setup.fetch import FetchError, fetch


def digests(targets: Iterable[TargetSpec], paths: SuitePaths) -> tuple[dict[str, str], list[str]]:
    """Key name -> digest for every key the fetched sources build, and what was skipped."""
    built: dict[str, str] = {}
    skipped: list[str] = []
    for target in targets:
        for ev in target.evaluations:
            if ev.integration != Integration.NATIVE or key_plugin(ev.key).match == MatchKind.FLAG:
                continue
            try:
                built.update(_evaluation(target, ev, paths, skipped))
            except (RunError, FetchError) as exc:
                skipped.append(f"{target.id} [{ev.mode.value}]: {exc}")
    return built, skipped


def _evaluation(
    target: TargetSpec, ev: Evaluation, paths: SuitePaths, skipped: list[str]
) -> dict[str, str]:
    plugin = key_plugin(ev.key)
    bench_src = _cached(target.source, paths)
    built: dict[str, str] = {}
    for task in plugin.tasks(bench_src) if plugin.tasks else [Task("")]:
        for variant in ev.variants:
            try:
                _, src = code_dir(
                    target, task, variant.name, bench_src, paths, lambda s: _cached(s, paths)
                )
            except (RunError, FetchError) as exc:
                where = variant.name + (f"#{task.task_id}" if task.task_id else "")
                skipped.append(f"{target.id} [{ev.mode.value}] {where}: {exc}")
                continue
            ctx = key_context(target, ev, variant.name, task, (bench_src, src), paths.root)
            key = plugin.build(ctx)
            built[key.name] = digest(key)
    return built


def _cached(source: Source, paths: SuitePaths) -> Path:
    """A source already in the cache, reset to its pin; a source never fetched stays so."""
    dest = paths.source_dir(source)
    if not dest.exists():
        raise RunError("source not fetched")
    return fetch(source, dest)
