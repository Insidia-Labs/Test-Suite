"""Catalog data types. Every type is frozen: the harness builds new values, never edits."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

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


class CatalogError(ValueError):
    """A manifest is missing a field or has a value the suite cannot use."""


@dataclass(frozen=True)
class Source:
    kind: SourceKind
    url: str
    commit: str = ""
    ref: str = ""
    sha256: str = ""
    submodules: bool = False


@dataclass(frozen=True)
class Expose:
    service: str
    port: int


@dataclass(frozen=True)
class Runtime:
    """How to start a live target. Paths are relative to the target's source root,
    or to the suite root when they start with ``suite:``."""

    compose: str
    expose: tuple[Expose, ...] = ()
    auto_expose: bool = False
    setup: str = ""
    base_path: str = "/"
    protocol: TargetProtocol = TargetProtocol.HTTP
    build_args: Mapping[str, str] = field(default_factory=dict)
    apt_snapshot: str = ""  # e.g. 20261119T000000Z: Debian apt sources pinned to that date
    base_images: str = ""  # suite: path to a YAML map of image:tag -> digest
    pip_constraints: str = ""  # suite: path to exact pins; every pip install is held to them
    model: str = ""  # a catalog model the target needs; reached through one gateway
    overlay: Mapping[str, str] = field(default_factory=dict)  # suite file -> path in the build copy


@dataclass(frozen=True)
class ViewSpec:
    """What the tool is allowed to read."""

    exclude: tuple[str, ...] = ()
    include: tuple[str, ...] = ()
    strip: tuple[str, ...] = ()
    rename: ViewRename = ViewRename.KEEP


@dataclass(frozen=True)
class Variant:
    name: str
    positive: bool | None = None  # None: each case carries its own label
    env: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Evaluation:
    mode: Mode
    key: str
    integration: Integration
    variants: tuple[Variant, ...]
    cwe_mode: CweMode = CweMode.FAMILY
    line_tolerance: int = 0
    params: Mapping[str, Any] = field(default_factory=dict)  # read by the key plugin
    requires_paths: tuple[str, ...] = ()  # must exist in the source before a run
    notes: str = ""  # for people: docs/ROADMAP.md shows a planned or bridge one's notes
    interface: AgentInterface | None = None  # agent-attack: how tools reach the agent

    def variant(self, name: str) -> Variant:
        for item in self.variants:
            if item.name == name:
                return item
        raise CatalogError(f"no variant {name!r}; have {[v.name for v in self.variants]}")


def speaks(tool_mode: ToolMode, ev: Evaluation) -> bool:
    """Whether the tool's adapter can reach the evaluation's target at all."""
    return ev.interface is None or ev.interface in tool_mode.speaks


@dataclass(frozen=True)
class Prepare:
    """A one-off setup step upstream documents (e.g. CredData's download_data.py).

    It runs ``command`` in a pinned ``image`` against a copy of the checkout. Files of
    the checkout must come out unchanged (the answer key is read from them); only new
    files may appear. ``cleanup`` paths are deleted afterwards.
    """

    image: str
    command: str
    outputs: tuple[str, ...]
    cleanup: tuple[str, ...] = ()
    network: bool = False


@dataclass(frozen=True)
class TargetSpec:
    id: str
    name: str
    level: Level
    capabilities: tuple[str, ...]
    source: Source
    license: str
    homepage: str
    contamination: Contamination
    evaluations: tuple[Evaluation, ...]
    runtime: Runtime | None = None
    view: ViewSpec = ViewSpec()
    archived: bool = False
    prepare: Prepare | None = None

    def evaluation(self, mode: Mode) -> Evaluation:
        for item in self.evaluations:
            if item.mode == mode:
                return item
        raise CatalogError(f"{self.id} has no {mode.value} evaluation")


@dataclass(frozen=True)
class ToolMode:
    command: str
    output: OutputFormat
    output_file: str = "results.sarif"
    speaks: tuple[AgentInterface, ...] = ()  # agent-attack: the interfaces it can attack


@dataclass(frozen=True)
class Install:
    """How to install a tool at its pinned version into the suite's own cache.

    archive: download ``url`` (checked against ``sha256``) and take ``binary`` from it.
    binary:  download ``url`` (checked) and install it under the name ``binary``.
    pip:     a virtualenv with ``packages`` (exact versions); expose ``binaries``.
             ``python`` picks the virtualenv's Python (default: ``tools.PIP_PYTHON``).
    docker:  pull ``image`` (pinned by digest).
    """

    kind: InstallKind
    url: str = ""
    sha256: str = ""
    binary: str = ""
    packages: tuple[str, ...] = ()
    binaries: tuple[str, ...] = ()
    image: str = ""
    python: str = ""


@dataclass(frozen=True)
class ToolSpec:
    id: str
    name: str
    version: str
    source: str
    license: str
    modes: Mapping[Mode, ToolMode]
    status: ToolStatus = ToolStatus.AVAILABLE
    image: str = ""
    env_passthrough: tuple[str, ...] = ()
    egress: tuple[str, ...] = ()  # hosts a sealed run may reach, through the proxy
    # mode -> the scored run (results/) or adapter check (.cache/checks/) that showed the
    # adapter works end to end
    verified: Mapping[Mode, str] = field(default_factory=dict)
    install: Install | None = None


@dataclass(frozen=True)
class ModelSpec:
    """A model the suite serves for LLM-backed targets (vLLM, pinned revision)."""

    id: str
    name: str
    license: str
    repo: str
    revision: str
    served_name: str
    server_package: str
    server_args: tuple[str, ...] = ()
    port: int = 8000


@dataclass(frozen=True)
class ProfileEntry:
    target: str
    mode: Mode
    variants: tuple[str, ...] = ()
    tasks: tuple[str, ...] = ()
    sample: int = 0
    seed: int = 0


@dataclass(frozen=True)
class Profile:
    id: str
    wall_seconds: int
    repeat: int
    budget_usd: float
    budget_tokens: int
    entries: tuple[ProfileEntry, ...]
