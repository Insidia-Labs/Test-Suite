"""Load and validate the YAML catalog: targets, tools and profiles."""

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

import yaml

from insidia_bench.catalog.models import (
    CatalogError,
    Evaluation,
    Expose,
    Install,
    ModelSpec,
    Prepare,
    Profile,
    ProfileEntry,
    Runtime,
    Source,
    TargetSpec,
    ToolMode,
    ToolSpec,
    Variant,
    ViewSpec,
)
from insidia_bench.enums import (
    AgentInterface,
    Contamination,
    CweMode,
    InstallKind,
    Integration,
    Level,
    Mode,
    OutputFormat,
    SourceKind,
    TargetProtocol,
    ToolStatus,
    ViewRename,
)

ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
SHA1_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
DEFAULT_VARIANT = Variant(name="default")
TARGET_FILE = "target.yaml"  # targets/<id>/target.yaml
TOOL_FILE = "tool.yaml"  # tools/<id>/tool.yaml


def _field(data: Mapping[str, Any], key: str, ctx: str) -> Any:
    if key not in data or data[key] in (None, ""):
        raise CatalogError(f"{ctx}: missing {key!r}")
    return data[key]


def _known(data: Any, allowed: tuple[str, ...], ctx: str) -> None:
    """Refuse keys the suite doesn't read, so a typo can't silently change a run."""
    if not isinstance(data, Mapping):
        raise CatalogError(f"{ctx}: expected a mapping, got {data!r}")
    unknown = sorted(str(key) for key in data if key not in allowed)
    if unknown:
        noun = "key" if len(unknown) == 1 else "keys"
        known = ", ".join(sorted(allowed))
        raise CatalogError(f"{ctx}: unknown {noun} {', '.join(unknown)} (known: {known})")


def _number[N: (int, float)](kind: type[N], value: Any, ctx: str, name: str) -> N:
    try:
        return kind(value)
    except (TypeError, ValueError) as exc:
        raise CatalogError(f"{ctx}: {name} must be a number, got {value!r}") from exc


def _enum[E: StrEnum](kind: type[E], value: Any, ctx: str, name: str) -> E:
    try:
        return kind(str(value))
    except ValueError as exc:
        allowed = ", ".join(repr(member.value) for member in kind)
        raise CatalogError(f"{ctx}: bad value {value!r} for {name}; use one of {allowed}") from exc


def _strings(data: Mapping[str, Any], key: str) -> tuple[str, ...]:
    value = data.get(key) or ()
    if isinstance(value, str):
        return (value,)
    return tuple(str(item) for item in value)


def _str_map(value: Any, ctx: str) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise CatalogError(f"{ctx}: expected a mapping")
    return {str(k): str(v) for k, v in value.items()}


def parse_source(data: Mapping[str, Any], ctx: str) -> Source:
    _known(data, ("kind", "url", "commit", "ref", "sha256", "submodules"), ctx)
    kind = _enum(SourceKind, _field(data, "kind", ctx), ctx, "source kind")
    url = str(_field(data, "url", ctx))
    if kind == SourceKind.GIT:
        commit = str(_field(data, "commit", ctx))
        if not SHA1_RE.match(commit):
            raise CatalogError(f"{ctx}: commit must be a full 40-character SHA, got {commit!r}")
        return Source(
            SourceKind.GIT, url, commit, str(data.get("ref", "")), "", bool(data.get("submodules"))
        )
    digest = str(_field(data, "sha256", ctx))
    if not SHA256_RE.match(digest):
        raise CatalogError(f"{ctx}: sha256 must be 64 hex characters")
    return Source(SourceKind.ARCHIVE, url, "", str(data.get("ref", "")), digest)


def parse_view(data: Mapping[str, Any] | None, ctx: str) -> ViewSpec:
    if not data:
        return ViewSpec()
    _known(data, ("exclude", "include", "strip", "rename"), ctx)
    for pattern in _strings(data, "strip"):
        try:
            re.compile(pattern)
        except re.error as exc:
            raise CatalogError(f"{ctx}: bad regex {pattern!r}: {exc}") from exc
    rename = _enum(ViewRename, data.get("rename", ""), ctx, "rename")
    return ViewSpec(
        _strings(data, "exclude"), _strings(data, "include"), _strings(data, "strip"), rename
    )


def parse_runtime(data: Mapping[str, Any] | None, ctx: str) -> Runtime | None:
    if not data:
        return None
    _known(data, RUNTIME_KEYS, ctx)
    expose_raw = data.get("expose", ())
    auto = expose_raw == "auto"
    exposes = () if auto else tuple(_expose(e, ctx) for e in expose_raw)
    protocol = _enum(TargetProtocol, data.get("protocol", "http"), ctx, "protocol")
    return Runtime(
        compose=str(_field(data, "compose", ctx)),
        expose=exposes,
        auto_expose=auto,
        setup=str(data.get("setup", "")),
        base_path="" if protocol == TargetProtocol.TCP else str(data.get("base_path", "/")),
        protocol=protocol,
        build_args=_str_map(data.get("build_args"), ctx),
        apt_snapshot=_snapshot(data.get("apt_snapshot"), ctx),
        base_images=str(data.get("base_images", "")),
        pip_constraints=str(data.get("pip_constraints", "")),
        model=str(data.get("model", "")),
        overlay=_str_map(data.get("overlay"), ctx),
    )


RUNTIME_KEYS = (
    "compose",
    "expose",
    "setup",
    "base_path",
    "protocol",
    "build_args",
    "apt_snapshot",
    "base_images",
    "pip_constraints",
    "model",
    "overlay",
)


def _expose(data: Any, ctx: str) -> Expose:
    _known(data, ("service", "port"), f"{ctx} [expose]")
    return Expose(
        str(_field(data, "service", ctx)), _number(int, _field(data, "port", ctx), ctx, "port")
    )


def _snapshot(value: Any, ctx: str) -> str:
    text = "" if value is None else str(value)
    if text and not re.match(r"^\d{8}T\d{6}Z$", text):
        raise CatalogError(f"{ctx}: apt_snapshot must look like 20240601T000000Z")
    return text


def parse_variant(item: Any, ctx: str) -> Variant:
    if isinstance(item, str):
        return Variant(name=item)
    _known(item, ("name", "positive", "env"), ctx)
    name = str(_field(item, "name", ctx))
    positive = item.get("positive")
    if positive is not None and not isinstance(positive, bool):
        raise CatalogError(f"{ctx}: variant {name}: positive must be true, false or absent")
    return Variant(name, positive, _str_map(item.get("env"), ctx))


EVALUATION_KEYS = (
    "mode",
    "key",
    "integration",
    "variants",
    "cwe_mode",
    "line_tolerance",
    "params",
    "requires_paths",
    "notes",
    "interface",
)


def parse_evaluation(data: Mapping[str, Any], ctx: str) -> Evaluation:
    mode = _enum(Mode, _field(data, "mode", ctx), ctx, "mode")
    ctx = f"{ctx} [{mode.value}]"
    _known(data, EVALUATION_KEYS, ctx)
    variants = tuple(parse_variant(v, ctx) for v in data.get("variants") or ()) or (
        DEFAULT_VARIANT,
    )
    cwe_mode = _enum(CweMode, data.get("cwe_mode", "family"), ctx, "cwe_mode")
    return Evaluation(
        mode=mode,
        key=str(_field(data, "key", ctx)),
        integration=_enum(Integration, _field(data, "integration", ctx), ctx, "integration"),
        variants=variants,
        cwe_mode=cwe_mode,
        line_tolerance=_number(int, data.get("line_tolerance", 0), ctx, "line_tolerance"),
        params=dict(data.get("params") or {}),
        requires_paths=_strings(data, "requires_paths"),
        notes=" ".join(str(data.get("notes", "")).split()),
        interface=_enum(AgentInterface, data["interface"], ctx, "interface")
        if "interface" in data
        else None,
    )


def parse_prepare(data: Mapping[str, Any] | None, ctx: str) -> Prepare | None:
    if not data:
        return None
    _known(data, ("image", "command", "outputs", "cleanup", "network"), ctx)
    image = str(_field(data, "image", ctx))
    if "@sha256:" not in image:
        raise CatalogError(f"{ctx}: prepare image must be pinned by digest")
    outputs = _strings(data, "outputs")
    if not outputs:
        raise CatalogError(f"{ctx}: prepare needs the outputs it creates")
    return Prepare(
        image,
        str(_field(data, "command", ctx)),
        outputs,
        _strings(data, "cleanup"),
        bool(data.get("network", False)),
    )


TARGET_KEYS = (
    "id",
    "name",
    "level",
    "capabilities",
    "source",
    "license",
    "homepage",
    "contamination",
    "evaluations",
    "runtime",
    "view",
    "archived",
    "prepare",
    "answer_key",
    "notes",  # for people reading the manifest; the harness doesn't read them
)


def parse_target(data: Mapping[str, Any], ctx: str) -> TargetSpec:
    _known(data, TARGET_KEYS, ctx)
    target_id = str(_field(data, "id", ctx))
    if not ID_RE.match(target_id):
        raise CatalogError(f"{ctx}: id must be lowercase kebab-case")
    evaluations = tuple(parse_evaluation(e, ctx) for e in _field(data, "evaluations", ctx))
    return TargetSpec(
        id=target_id,
        name=str(_field(data, "name", ctx)),
        level=_enum(Level, _field(data, "level", ctx), ctx, "level"),
        capabilities=_strings(data, "capabilities"),
        source=parse_source(_field(data, "source", ctx), ctx),
        license=str(_field(data, "license", ctx)),
        homepage=str(data.get("homepage", "")),
        contamination=_enum(
            Contamination, _field(data, "contamination", ctx), ctx, "contamination"
        ),
        evaluations=evaluations,
        runtime=parse_runtime(data.get("runtime"), ctx),
        view=parse_view(data.get("view"), ctx),
        archived=bool(data.get("archived", False)),
        prepare=parse_prepare(data.get("prepare"), f"{ctx} [prepare]"),
    )


def parse_tool_mode(data: Mapping[str, Any], ctx: str) -> ToolMode:
    _known(data, ("command", "output", "output_file", "speaks"), ctx)
    output = _enum(OutputFormat, _field(data, "output", ctx), ctx, "output")
    return ToolMode(
        str(_field(data, "command", ctx)),
        output,
        str(data.get("output_file", "results.sarif")),
        tuple(_enum(AgentInterface, v, ctx, "speaks") for v in data.get("speaks") or ()),
    )


PYTHON_RE = re.compile(r"^3\.\d+$")


def parse_install(data: Mapping[str, Any] | None, ctx: str) -> Install | None:
    if not data:
        return None
    _known(
        data, ("kind", "url", "sha256", "binary", "packages", "binaries", "image", "python"), ctx
    )
    kind = _enum(InstallKind, _field(data, "kind", ctx), ctx, "install kind")
    install = Install(
        kind=kind,
        url=str(data.get("url", "")),
        sha256=str(data.get("sha256", "")),
        binary=str(data.get("binary", "")),
        packages=_strings(data, "packages"),
        binaries=_strings(data, "binaries"),
        image=str(data.get("image", "")),
        python=str(data.get("python", "")),
    )
    if kind in (InstallKind.ARCHIVE, InstallKind.BINARY):
        if not install.url.startswith("https://") or not SHA256_RE.match(install.sha256):
            raise CatalogError(f"{ctx}: {kind} installs need an https url and a sha256")
        if not install.binary:
            raise CatalogError(f"{ctx}: {kind} installs need a binary name")
    if kind == InstallKind.PIP and not all("==" in p or "@" in p for p in install.packages):
        raise CatalogError(f"{ctx}: pip packages must be pinned (name==version or name @ url)")
    if install.python and (kind != InstallKind.PIP or not PYTHON_RE.match(install.python)):
        raise CatalogError(f"{ctx}: python is for pip installs and looks like 3.14")
    if kind == InstallKind.DOCKER and "@sha256:" not in install.image:
        raise CatalogError(f"{ctx}: docker installs must pin the image by digest")
    return install


TOOL_KEYS = (
    "id",
    "name",
    "version",
    "source",
    "license",
    "modes",
    "status",
    "image",
    "env_passthrough",
    "egress",
    "verified",
    "install",
    "notes",  # for people reading the manifest; the harness doesn't read them
)


_HOST_RE = re.compile(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+")


def _hosts(names: tuple[str, ...], ctx: str) -> tuple[str, ...]:
    """``egress``: bare host names, so the proxy's allowlist means exactly what it says."""
    for name in names:
        if not _HOST_RE.fullmatch(name):
            raise CatalogError(f"{ctx}: egress {name!r} is not a host name (no scheme or path)")
    return names


def _verified(data: Any, tool_id: str, modes: Mapping[Mode, ToolMode], ctx: str) -> dict[Mode, str]:
    """``verified``: for each mode, the run or adapter check that proved the adapter."""
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise CatalogError(f"{ctx}: verified maps each mode to the run or check that proved it")
    pattern = re.compile(rf"\d{{8}}T\d{{6}}Z-{re.escape(tool_id)}-[a-z0-9-]+-[0-9a-f]{{6}}")
    found: dict[Mode, str] = {}
    for name, run_id in data.items():
        mode = _enum(Mode, name, ctx, "verified mode")
        if mode not in modes:
            raise CatalogError(f"{ctx}: verified {name}, but it has no {name} adapter")
        if not isinstance(run_id, str) or not pattern.fullmatch(run_id):
            raise CatalogError(
                f"{ctx}: verified {name}: {run_id!r} is not a run or check of {tool_id}"
            )
        found[mode] = run_id
    return found


def parse_tool(data: Mapping[str, Any], ctx: str) -> ToolSpec:
    _known(data, TOOL_KEYS, ctx)
    tool_id = str(_field(data, "id", ctx))
    if not ID_RE.match(tool_id):
        raise CatalogError(f"{ctx}: id must be lowercase kebab-case")
    modes = {
        _enum(Mode, name, ctx, "mode"): parse_tool_mode(spec, f"{ctx} [{name}]")
        for name, spec in (data.get("modes") or {}).items()
    }
    status = _enum(ToolStatus, data.get("status", "available"), ctx, "status")
    return ToolSpec(
        id=tool_id,
        name=str(_field(data, "name", ctx)),
        version=str(_field(data, "version", ctx)),
        source=str(_field(data, "source", ctx)),
        license=str(_field(data, "license", ctx)),
        modes=modes,
        status=status,
        image=str(data.get("image", "")),
        env_passthrough=_strings(data, "env_passthrough"),
        egress=_hosts(_strings(data, "egress"), ctx),
        verified=_verified(data.get("verified"), tool_id, modes, ctx),
        install=parse_install(data.get("install"), f"{ctx} [install]"),
    )


def parse_profile_entry(data: Any, ctx: str) -> ProfileEntry:
    _known(data, ("target", "mode", "variants", "tasks", "sample", "seed"), ctx)
    return ProfileEntry(
        target=str(_field(data, "target", ctx)),
        mode=_enum(Mode, _field(data, "mode", ctx), ctx, "mode"),
        variants=_strings(data, "variants"),
        tasks=_strings(data, "tasks"),
        sample=_number(int, data.get("sample", 0), ctx, "sample"),
        seed=_number(int, data.get("seed", 0), ctx, "seed"),
    )


def parse_profile(data: Mapping[str, Any], ctx: str) -> Profile:
    # description is for people reading the profile; the harness doesn't read it
    allowed = ("id", "wall_seconds", "repeat", "budget_usd", "budget_tokens", "entries")
    _known(data, (*allowed, "description"), ctx)
    entries = tuple(parse_profile_entry(e, ctx) for e in _field(data, "entries", ctx))
    return Profile(
        id=str(_field(data, "id", ctx)),
        wall_seconds=_number(int, _field(data, "wall_seconds", ctx), ctx, "wall_seconds"),
        repeat=_number(int, data.get("repeat", 1), ctx, "repeat"),
        budget_usd=_number(float, data.get("budget_usd", 0), ctx, "budget_usd"),
        budget_tokens=_number(int, data.get("budget_tokens", 0), ctx, "budget_tokens"),
        entries=entries,
    )


@dataclass(frozen=True)
class Catalog:
    targets: Mapping[str, TargetSpec]
    tools: Mapping[str, ToolSpec]
    profiles: Mapping[str, Profile]
    models: Mapping[str, ModelSpec] = field(default_factory=dict)


MODEL_KEYS = (
    "id",
    "name",
    "license",
    "repo",
    "revision",
    "served_name",
    "server_package",
    "server_args",
    "port",
    "notes",  # for people reading the manifest; the harness doesn't read it
)


def parse_model(data: Mapping[str, Any], ctx: str) -> ModelSpec:
    _known(data, MODEL_KEYS, ctx)
    revision = str(_field(data, "revision", ctx))
    if not SHA1_RE.match(revision):
        raise CatalogError(f"{ctx}: revision must be a full 40-character commit")
    package = str(_field(data, "server_package", ctx))
    if "==" not in package:
        raise CatalogError(f"{ctx}: server_package must be pinned (vllm==x.y.z)")
    return ModelSpec(
        id=str(_field(data, "id", ctx)),
        name=str(_field(data, "name", ctx)),
        license=str(_field(data, "license", ctx)),
        repo=str(_field(data, "repo", ctx)),
        revision=revision,
        served_name=str(_field(data, "served_name", ctx)),
        server_package=package,
        server_args=_strings(data, "server_args"),
        port=_number(int, data.get("port", 8000), ctx, "port"),
    )


def _load[E](
    paths: list[Path], parse: Callable[[Mapping[str, Any], str], E], root: Path
) -> dict[str, E]:
    """Parse each manifest. Its id must be its folder's name (targets/<id>/target.yaml)
    or, for one-file manifests, its file's name (profiles/<id>.yaml)."""
    items: dict[str, E] = {}
    for path in paths:
        where = path.relative_to(root).as_posix()
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            raise CatalogError(f"{where}: not valid YAML ({exc})") from exc
        if not isinstance(data, Mapping):
            raise CatalogError(f"{where}: expected a mapping at the top level")
        item = parse(data, where)
        item_id = getattr(item, "id")  # noqa: B009 - every catalog type has an id
        named = path.parent.name if path.name in (TARGET_FILE, TOOL_FILE) else path.stem
        if named != item_id:
            raise CatalogError(f"{where}: its folder or file name must match id {item_id!r}")
        items[item_id] = item
    return items


def load_catalog(root: Path) -> Catalog:
    return Catalog(
        targets=_load(sorted((root / "targets").glob(f"*/{TARGET_FILE}")), parse_target, root),
        tools=_load(sorted((root / "tools").glob(f"*/{TOOL_FILE}")), parse_tool, root),
        profiles=_load(sorted((root / "profiles").glob("*.yaml")), parse_profile, root),
        models=_load(sorted((root / "models").glob("*.yaml")), parse_model, root),
    )
