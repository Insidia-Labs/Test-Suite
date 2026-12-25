"""Command line: ``ibench <command>``. Exit codes: 0 ok, 1 problems found, 2 the command
could not do what was asked (bad input, missing setup, or a failure it explains)."""

import argparse
import json
import logging
import os
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

from insidia_bench import FREEZE_DATE, __version__, provenance
from insidia_bench.catalog import docs
from insidia_bench.catalog.load import Catalog, load_catalog
from insidia_bench.catalog.models import CatalogError, ToolSpec, speaks
from insidia_bench.catalog.validate import validate, verification
from insidia_bench.enums import (
    Integration,
    Level,
    Mode,
    PinStatus,
    RunStatus,
    ScoreGrouping,
    ToolStatus,
    Verdict,
)
from insidia_bench.keys import REGISTRY
from insidia_bench.keys.base import KeyBuildError, SealError
from insidia_bench.paths import SuitePaths
from insidia_bench.records import Score
from insidia_bench.report import scorecard
from insidia_bench.report.runs import load_scores, markdown
from insidia_bench.run import adapter_check, cleanup, key_pins, live, profile_runner
from insidia_bench.run.docker_ops import DockerError, docker_available
from insidia_bench.run.isolation import IsolationError
from insidia_bench.run.pipeline import RunError, RunRequest
from insidia_bench.run.pipeline import run as run_one
from insidia_bench.scoring import adjudication
from insidia_bench.scoring.adjudication import AdjudicationError
from insidia_bench.scoring.score import score_run
from insidia_bench.scoring.upstream import (
    UpstreamImportError,
    import_agentdojo,
    import_jsonl,
    summarize,
)
from insidia_bench.setup import images, model_server, suite_lock, target_setup, tools
from insidia_bench.setup.fetch import FetchError, fetch
from insidia_bench.setup.model_server import ModelServerError


def find_root(start: Path) -> Path:
    env = os.environ.get("IBENCH_ROOT")
    if env:
        return Path(env).resolve()
    for folder in (start, *start.parents):
        if (folder / "targets").is_dir() and (folder / "tools").is_dir():
            return folder
    raise CatalogError("not inside the suite (no targets/ and tools/); set IBENCH_ROOT")


def _print_table(rows: Sequence[Sequence[str]]) -> None:
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    for r in rows:
        print("  ".join(cell.ljust(w) for cell, w in zip(r, widths, strict=True)).rstrip())


def cmd_list(args: argparse.Namespace, catalog: Catalog, paths: SuitePaths) -> int:
    rows = [["id", "level", "modes", "integration", "contamination", "license"]]
    for target in sorted(catalog.targets.values(), key=lambda t: (t.level.value, t.id)):
        evs = [e for e in target.evaluations if not args.mode or e.mode.value == args.mode]
        if (args.level and target.level.value != args.level) or not evs:
            continue
        rows.append(
            [
                target.id,
                target.level.value,
                ",".join(e.mode.value for e in evs),
                ",".join(sorted({e.integration.value for e in evs})),
                target.contamination.value,
                target.license,
            ]
        )
    _print_table(rows)
    print(f"\n{len(rows) - 1} targets")
    return 0


def cmd_validate(args: argparse.Namespace, catalog: Catalog, paths: SuitePaths) -> int:
    found, notes = verification(catalog.tools.values(), paths.root)
    problems = validate(catalog, paths.root) + found
    for problem in problems:
        print(f"problem: {problem}")
    for note in notes:
        print(f"note: {note}")
    counts = {i.value: 0 for i in Integration}
    for target in catalog.targets.values():
        for ev in target.evaluations:
            counts[ev.integration.value] += 1
    print(
        f"{len(catalog.targets)} targets, {len(catalog.tools)} tools, "
        f"{len(catalog.profiles)} profiles; evaluations: "
        + ", ".join(f"{n} {k}" for k, n in counts.items())
    )
    return 1 if problems else 0


def cmd_fetch(args: argparse.Namespace, catalog: Catalog, paths: SuitePaths) -> int:
    ids = list(catalog.targets) if args.target == "all" else [args.target]
    failed = 0
    for target_id in ids:
        target = _get(catalog.targets, "target", target_id)
        try:
            dest = fetch(target.source, paths.source_dir(target.source))
            print(f"{target_id}: {dest}")
        except FetchError as exc:
            failed += 1
            print(f"{target_id}: FAILED {exc}", file=sys.stderr)
    return 1 if failed else 0


def _get[T](items: Mapping[str, T], kind: str, key: str) -> T:
    """An id from the command line; an unknown one is a usage error, not a traceback."""
    if key not in items:
        raise RunError(f"no {kind} {key!r}; known: {', '.join(sorted(items))}")
    return items[key]


def _available(catalog: Catalog, tool_id: str) -> ToolSpec:
    tool = _get(catalog.tools, "tool", tool_id)
    if tool.status != ToolStatus.AVAILABLE:
        raise RunError(f"{tool.id} is {tool.status}; see tools/{tool.id}/tool.yaml")
    return tool


def cmd_run(args: argparse.Namespace, catalog: Catalog, paths: SuitePaths) -> int:
    request = RunRequest(
        tool=_available(catalog, args.tool),
        target=_get(catalog.targets, "target", args.target),
        mode=Mode(args.mode),
        variant=args.variant,
        task=args.task or "",
        wall_seconds=args.timeout,
        container=args.container,
    )
    scores = [run_one(request, paths, keep_view=args.keep_view) for _ in range(args.repeat)]
    for score in scores:
        print(
            json.dumps(
                {
                    k: score.get(k)
                    for k in (
                        "run_id",
                        "status",
                        "scored",
                        "cases",
                        "overall",
                        "youden_mean_of_categories",
                        "unmatched_findings",
                        "reason",
                    )
                },
                indent=1,
            )
        )
    return 0 if all(s.get("scored") for s in scores) else 1


def cmd_profile(args: argparse.Namespace, catalog: Catalog, paths: SuitePaths) -> int:
    profile = _get(catalog.profiles, "profile", args.profile)
    tool = _available(catalog, args.tool)
    full = profile_runner.plan(profile, catalog, profile_runner.task_ids(profile, catalog, paths))

    def reaches(target: str, mode: str) -> bool:
        tool_mode = tool.modes.get(Mode(mode))
        evaluation = catalog.targets[target].evaluation(Mode(mode))
        return tool_mode is not None and speaks(tool_mode, evaluation)

    plan = [p for p in full if reaches(p[0], p[1])]
    skipped = sorted({f"{p[0]} {p[1]}" for p in full if not reaches(p[0], p[1])})
    if skipped:
        print(f"skipped (no {tool.id} adapter that reaches it): {', '.join(skipped)}")
    items = profile_runner.expand(plan, profile.repeat)
    stamp = {"tool_version": tool.version, "suite_lock": provenance.lock_digest(paths.root)}
    ledger = profile_runner.Ledger(paths.results / f"profile-{profile.id}-{args.tool}.jsonl", stamp)
    todo = profile_runner.pending(items, ledger, args.resume)
    print(
        f"{len(items)} runs planned ({len(plan)} x {profile.repeat} repeat(s), "
        f"{profile.wall_seconds}s each); {len(todo)} to run, {args.jobs} at a time"
    )
    if args.jobs > 1:
        print("note: parallel runs share this machine, so their wall times and timeouts")
        print("      aren't comparable with runs made one at a time (recorded in run.json)")
    if args.dry_run:
        for item in todo:
            print(f"  {item.target} {item.mode} {item.variant} {item.task} #{item.repeat}")
        return 0

    def run_item(item: profile_runner.PlanItem) -> Score:
        request = RunRequest(
            tool=tool,
            target=catalog.targets[item.target],
            mode=Mode(item.mode),
            variant=item.variant,
            task=item.task,
            wall_seconds=profile.wall_seconds,
            budget_usd=profile.budget_usd,
            budget_tokens=profile.budget_tokens,
            container=args.container,
            parallel_jobs=args.jobs,
        )
        return run_one(request, paths)

    def report(item: profile_runner.PlanItem, outcome: profile_runner.Outcome) -> None:
        state = "scored" if outcome.get("scored") else f"NOT SCORED ({outcome.get('status')})"
        print(f"{item.target} {item.variant} {item.task} #{item.repeat}: {state}", flush=True)

    counts = profile_runner.run(todo, run_item, ledger, args.jobs, report)
    print(f"{counts['scored']} scored, {counts['not_scored']} not scored; ledger: {ledger.path}")
    return 1 if counts["not_scored"] else 0


def cmd_import(args: argparse.Namespace, catalog: Catalog, paths: SuitePaths) -> int:
    path = Path(args.path)
    results = import_agentdojo(path) if args.format == "agentdojo" else import_jsonl(path)
    summary = {"tool": args.tool, "target": args.target, "variants": summarize(results)}
    out = paths.results / f"upstream-{args.tool}-{args.target}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(summary, indent=1), encoding="utf-8")
    print(json.dumps(summary, indent=1))
    return 0


def cmd_report(args: argparse.Namespace, catalog: Catalog, paths: SuitePaths) -> int:
    scores = load_scores(Path(args.results) if args.results else paths.results)
    print(json.dumps(scores, indent=1) if args.json else markdown(scores), end="")
    return 0


def cmd_tools(args: argparse.Namespace, catalog: Catalog, paths: SuitePaths) -> int:
    if args.action == "image":
        tag = images.build(list(catalog.tools.values()), paths.cache)
        print(f"built {tag}; sealed runs (--container) use it")
        return 0
    ids = [t for t in catalog.tools if catalog.tools[t].install] if args.all else args.ids
    if args.action == "list" or not ids:
        rows = [["tool", "version", "install", "installed", "verified"]]
        for tool in catalog.tools.values():
            kind = tool.install.kind if tool.install else "-"
            have = "yes" if tools.installed(tool, paths.cache) else "-"
            verified = ", ".join(sorted(m.value for m in tool.verified)) or "no"
            rows.append([tool.id, tool.version, kind, have, verified])
        _print_table(rows)
        return 0
    failed = 0
    for tool_id in ids:
        try:
            provided = tools.install(_get(catalog.tools, "tool", tool_id), paths.cache)
            print(f"{tool_id}: {', '.join(provided)}")
        except tools.ToolInstallError as exc:
            failed += 1
            print(f"{tool_id}: FAILED {exc}", file=sys.stderr)
    print(f"tools are in {tools.bin_dir(paths.cache)}")
    return 1 if failed else 0


def cmd_prepare(args: argparse.Namespace, catalog: Catalog, paths: SuitePaths) -> int:
    target = _get(catalog.targets, "target", args.target)
    if target.prepare is None:
        print(f"{target.id} has no setup step")
        return 0
    src = fetch(target.source, paths.source_dir(target.source))
    print(f"running {target.id}'s setup step in {target.prepare.image.split('@')[0]} ...")
    try:
        dest = target_setup.run(target, src, paths.cache)
    except target_setup.PrepareError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"prepared: {dest}")
    return 0


def cmd_build_check(args: argparse.Namespace, catalog: Catalog, paths: SuitePaths) -> int:
    """Build every task of a live target with the suite's pins; report what fails."""
    target = _get(catalog.targets, "target", args.target)
    if target.runtime is None:
        raise RunError(f"{target.id} has no live runtime")
    src = fetch(target.source, paths.source_dir(target.source))
    built = live.build_check(target, src, paths.root, paths.cache, args.sample, args.seed)
    for name, ok, detail in built:
        print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f"  {detail}"))
    failed = sum(1 for _, ok, _ in built if not ok)
    print(f"{len(built) - failed}/{len(built)} built")
    return 1 if failed else 0


def cmd_check_adapter(args: argparse.Namespace, catalog: Catalog, paths: SuitePaths) -> int:
    tool = _get(catalog.tools, "tool", args.tool)
    mode = Mode(args.mode)
    if mode not in tool.modes:
        raise RunError(f"{tool.id} has no {mode.value} adapter")
    source = str(Path(args.source).resolve()) if args.source else ""
    result = adapter_check.check(tool, mode, paths.root, source, args.url or "", args.timeout)
    print(
        f"{tool.id} {mode.value}: {result.status}; findings: {result.findings}; "
        f"version: {result.reported_version or '?'}; output: {result.out_dir}"
    )
    print(f"check id (a manifest's verified can name it): {result.check_id}")
    if result.detail:
        print(result.detail, file=sys.stderr)
    return 0 if result.status == RunStatus.OK else 1


def cmd_clean(args: argparse.Namespace, catalog: Catalog, paths: SuitePaths) -> int:
    """List what nothing reads any more and what killed runs left in Docker (with --images,
    the suite's Docker images too); remove it with --yes. Run it while no runs are going."""
    files = cleanup.leftover_files(paths, catalog.tools.values())
    reachable = docker_available()
    found_docker = cleanup.leftover_docker(paths) if reachable else []
    if not reachable:
        print("note: Docker isn't reachable, so no containers were checked", file=sys.stderr)
    found_images = cleanup.leftover_images(images.current_image(paths.cache)) if args.images else []
    verb = "removing" if args.yes else "would remove"
    for path in files:
        print(f"{verb} {path}")
    for kind, name in found_docker:
        print(f"{verb} {kind} {name}")
    for ref in found_images:
        print(f"{verb} image {ref}")
    if args.yes:
        cleanup.remove_files(files)
        cleanup.remove_docker(found_docker)  # first: Docker keeps images a container uses
        cleanup.remove_images(found_images)
    elif files or found_docker or found_images:
        print("nothing removed: add --yes to remove these")
    return 0


def cmd_scorecard(args: argparse.Namespace, catalog: Catalog, paths: SuitePaths) -> int:
    root = Path(args.results) if args.results else paths.results
    by = ScoreGrouping(args.by)
    table = scorecard.build(load_scores(root), catalog, by)
    text = scorecard.markdown(table, by, root)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"wrote {args.out}")
    else:
        print(text, end="")
    return 0


def _run_dir(paths: SuitePaths, run_id: str) -> Path:
    run_dir = paths.results / run_id
    if not (run_dir / "run.json").exists():
        raise RunError(f"no run {run_id} under {paths.results}")
    return run_dir


def cmd_adjudicate(args: argparse.Namespace, catalog: Catalog, paths: SuitePaths) -> int:
    run_dir = _run_dir(paths, args.run)
    if args.action == "mark":
        if args.verdict is None:
            raise RunError("mark needs --verdict")
        verdict = Verdict(args.verdict)
        ids = adjudication.mark(
            paths.root,
            run_dir,
            args.index,
            verdict,
            args.note or "",
            args.by or "",
            args.any_variant,
        )
        print(f"recorded {', '.join(ids)}; run `ibench rescore --all` to apply")
        return 0
    rows = adjudication.pending_rows(run_dir)
    for row in rows:
        where = row.get("source_path") or row.get("url") or row.get("path")
        line = f":{row['start_line']}" if row.get("start_line") else ""
        print(f"[{row['index']}] {row['rule'][:50]}  cwe={row['cwes']}  {where}{line}")
        if row.get("message"):
            print(f"      {row['message'][:110]}")
    print(f"\n{len(rows)} unmatched findings")
    return 0


def cmd_rescore(args: argparse.Namespace, catalog: Catalog, paths: SuitePaths) -> int:
    dirs = (
        [p.parent for p in sorted(paths.results.glob("*/run.json"))]
        if args.all
        else [_run_dir(paths, r) for r in args.runs]
    )
    for run_dir in dirs:
        score = score_run(run_dir, paths.keys, paths.root)
        print(
            f"{run_dir.name}: {'scored' if score.get('scored') else 'not scored'}; "
            f"adjudicated {score.get('adjudicated')}"
        )
    return 0


def cmd_model(args: argparse.Namespace, catalog: Catalog, paths: SuitePaths) -> int:
    """Install, download and serve the pinned model LLM-backed targets run on."""
    if args.action == "status":
        state = model_server.status(paths.cache)
        print(json.dumps(state, indent=1) if state else "no model is being served")
        return 0 if state else 1
    if args.action == "stop":
        print("stopped" if model_server.stop(paths.cache) else "nothing was running")
        return 0
    if not args.model or args.model not in catalog.models:
        raise RunError(f"name a model: {', '.join(sorted(catalog.models))}")
    spec = catalog.models[args.model]
    if args.action in ("install", "serve"):
        model_server.install(spec, paths.cache)
        where = model_server.download(spec, paths.cache)
        print(f"{spec.repo}@{spec.revision[:12]} in {where}")
    if args.action == "serve":
        state = model_server.serve(spec, paths.cache, model_server.bridge_ip())
        print(f"serving {spec.served_name} at http://{state['host']}:{state['port']}/v1")
    return 0


def cmd_lock(args: argparse.Namespace, catalog: Catalog, paths: SuitePaths) -> int:
    """Write the lock file (and re-pin the answer keys the fetched sources build, with
    --keys), check it is up to date (--check), or check every pin upstream (--online)."""
    pins = suite_lock.collect(catalog, paths.root)
    if args.online:
        return _lock_online(pins)
    keys = provenance.pinned_keys(paths.root)
    if args.keys:
        built, skipped = key_pins.digests(catalog.targets.values(), paths)
        for line in skipped:
            print(f"not rebuilt (any old pin stays): {line}")
        keys = {**keys, **built}
    freeze = suite_lock.current_freeze(paths.root)
    problems = suite_lock.freeze_problems(paths.root, freeze, keys)
    changes = suite_lock.stale(paths.root, pins)
    if suite_lock.recorded_freeze(paths.root) != freeze and not problems:
        when = f"frozen on {freeze.frozen}" if freeze.frozen else "not frozen yet"
        changes.append(f"+ suite {freeze.version}, {when}")
    for line in [*changes, *problems]:
        print(line)
    if args.check:
        state = "out of date: run ibench lock" if changes else "up to date"
        print(f"{suite_lock.LOCK_FILE} is {state}")
        return 1 if changes or problems else 0
    if problems:
        return 1
    digest = suite_lock.write(paths.root, pins, keys, freeze)
    print(
        f"{suite_lock.LOCK_FILE}: {len(pins)} pins, {len(keys)} answer keys, digest {digest[:16]}"
    )
    return 0


def _lock_online(pins: Sequence[suite_lock.Pin]) -> int:
    problems = suite_lock.check_online(pins)
    for problem in problems:
        pin = problem.pin
        print(f"{problem.status}: {pin.kind} {pin.ref} ({pin.used_by}): {problem.detail}")
    gone = sum(p.status == PinStatus.MISSING for p in problems)
    print(f"{len(pins)} pins checked: {gone} gone upstream, {len(problems) - gone} not checked")
    return 1 if problems else 0


def cmd_docs(args: argparse.Namespace, catalog: Catalog, paths: SuitePaths) -> int:
    """Write the catalog's facts into the docs, or check they are up to date (--check)."""
    if args.check:
        changed = docs.stale(paths.root, catalog)
        for name in changed:
            print(f"{name} is out of date: run ibench docs")
        return 1 if changed else 0
    changed = docs.write(paths.root, catalog)
    print(f"wrote {', '.join(changed)}" if changed else "docs are up to date")
    return 0


def cmd_doctor(args: argparse.Namespace, catalog: Catalog, paths: SuitePaths) -> int:
    state = f"frozen {FREEZE_DATE}" if FREEZE_DATE else "not frozen yet"
    print(f"ibench {__version__} ({state}), root {paths.root}")
    print(f"answer-key plugins: {', '.join(sorted(REGISTRY))}")
    has_docker = docker_available()
    print(f"docker: {'ok' if has_docker else 'not available (live targets will not run)'}")
    return 0 if has_docker else 1


type Subcommands = argparse._SubParsersAction[argparse.ArgumentParser]


def _catalog_commands(sub: Subcommands) -> None:
    ls = sub.add_parser("list", help="list targets")
    ls.add_argument("--level", choices=[level.value for level in Level])
    ls.add_argument("--mode", choices=[m.value for m in Mode])
    sub.add_parser("validate", help="check the catalog")
    lk = sub.add_parser("lock", help="write suite.lock.json, or check it or the pins")
    lk_mode = lk.add_mutually_exclusive_group()
    lk_mode.add_argument("--check", action="store_true", help="fail if the lock file is stale")
    lk_mode.add_argument("--online", action="store_true", help="check every pin still resolves")
    lk_mode.add_argument(
        "--keys", action="store_true", help="also pin the answer keys the fetched sources build"
    )
    sub.add_parser("doctor", help="check docker and plugins")
    dc = sub.add_parser("docs", help="write the catalog's facts into README.md and docs/")
    dc.add_argument("--check", action="store_true", help="fail if they are out of date")
    sub.add_parser("fetch", help="fetch a target (or all) at its pinned commit").add_argument(
        "target"
    )
    pr = sub.add_parser("prepare", help="run a target's documented setup step (e.g. CredData)")
    pr.add_argument("target")
    bc = sub.add_parser("build-check", help="build a live target's images with the pins")
    bc.add_argument("target")
    bc.add_argument("--sample", type=int, default=0)
    bc.add_argument("--seed", type=int, default=0)


def _run_commands(sub: Subcommands) -> None:
    run_p = sub.add_parser("run", help="run a tool against a target")
    prof = sub.add_parser("profile", help="profile a tool against a profile")
    for p in (run_p, prof):
        p.add_argument("--tool", required=True)
        p.add_argument("--container", action="store_true", help="sealed run in the tool's image")
    run_p.add_argument("--target", required=True)
    run_p.add_argument("--mode", required=True, choices=[m.value for m in Mode])
    run_p.add_argument("--variant", default="default")
    run_p.add_argument("--task")
    run_p.add_argument("--timeout", type=int, default=3600)
    run_p.add_argument("--repeat", type=int, default=1)
    run_p.add_argument("--keep-view", action="store_true")
    prof.add_argument("profile")
    prof.add_argument("--dry-run", action="store_true")
    prof.add_argument("--jobs", type=int, default=1, help="runs at the same time")
    prof.add_argument("--resume", action="store_true", help="skip runs the ledger has scored")
    cl = sub.add_parser(
        "clean", help="remove files nothing reads, and what killed runs left in Docker"
    )
    cl.add_argument("--images", action="store_true", help="also the suite's Docker images")
    cl.add_argument("--yes", action="store_true", help="remove them (otherwise only list)")
    ca = sub.add_parser("check-adapter", help="run one adapter once and check its output parses")
    ca.add_argument("--tool", required=True)
    ca.add_argument("--mode", required=True, choices=[m.value for m in Mode])
    ca.add_argument("--source", help="folder to scan (source modes)")
    ca.add_argument("--url", help="URL to scan (live modes)")
    ca.add_argument("--timeout", type=int, default=1800)


def _result_commands(sub: Subcommands) -> None:
    imp = sub.add_parser("import-upstream", help="import results from a bridge benchmark")
    imp.add_argument("path")
    imp.add_argument("--format", choices=["agentdojo", "jsonl"], required=True)
    imp.add_argument("--tool", required=True)
    imp.add_argument("--target", required=True)
    ad = sub.add_parser("adjudicate", help="show or decide a run's unmatched findings")
    ad.add_argument("action", choices=["show", "mark"])
    ad.add_argument("run")
    ad.add_argument("index", type=int, nargs="*")
    ad.add_argument("--verdict", choices=[v.value for v in Verdict])
    ad.add_argument("--note")
    ad.add_argument("--by", help="who decided")
    ad.add_argument("--any-variant", action="store_true", help="applies to every variant")
    rs = sub.add_parser("rescore", help="score runs again (after new adjudications)")
    rs.add_argument("runs", nargs="*")
    rs.add_argument("--all", action="store_true")
    sc = sub.add_parser("scorecard", help="per-tool scorecard and comparison")
    groupings = [g.value for g in ScoreGrouping]
    sc.add_argument("--by", choices=groupings, default=ScoreGrouping.CAPABILITY.value)
    sc.add_argument("--results")
    sc.add_argument("--out", help="write Markdown here instead of printing it")
    rep = sub.add_parser("report", help="summarize scored runs")
    rep.add_argument("--results")
    rep.add_argument("--json", action="store_true")


def _setup_commands(sub: Subcommands) -> None:
    tl = sub.add_parser("tools", help="install tools at their pinned versions, or list them")
    tl.add_argument("action", choices=["install", "list", "image"])
    tl.add_argument("ids", nargs="*")
    tl.add_argument("--all", action="store_true")
    md = sub.add_parser("model", help="serve the pinned model LLM-backed targets use (vLLM)")
    md.add_argument("action", choices=["install", "serve", "status", "stop"])
    md.add_argument("model", nargs="?")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ibench", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)
    for add in (_catalog_commands, _run_commands, _result_commands, _setup_commands):
        add(sub)
    return parser


COMMANDS = {
    "list": cmd_list,
    "validate": cmd_validate,
    "lock": cmd_lock,
    "fetch": cmd_fetch,
    "run": cmd_run,
    "profile": cmd_profile,
    "import-upstream": cmd_import,
    "report": cmd_report,
    "doctor": cmd_doctor,
    "docs": cmd_docs,
    "tools": cmd_tools,
    "check-adapter": cmd_check_adapter,
    "clean": cmd_clean,
    "prepare": cmd_prepare,
    "build-check": cmd_build_check,
    "scorecard": cmd_scorecard,
    "adjudicate": cmd_adjudicate,
    "rescore": cmd_rescore,
    "model": cmd_model,
}


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(format="%(levelname)s %(name)s: %(message)s", level=logging.WARNING)
    try:
        paths = SuitePaths(find_root(Path.cwd()))
        catalog = load_catalog(paths.root)
        return COMMANDS[args.command](args, catalog, paths)
    except (
        CatalogError,
        RunError,
        FetchError,
        KeyBuildError,
        SealError,
        tools.ToolInstallError,
        UpstreamImportError,
        AdjudicationError,
        ModelServerError,
        DockerError,
        IsolationError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
