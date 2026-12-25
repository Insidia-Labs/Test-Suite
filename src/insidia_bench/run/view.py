"""Build the copy of a target's source that a tool is allowed to read.

Answer files are left out, in-source answer markers are removed (line numbers stay
the same), and with ``rename: opaque`` file names are replaced by random ones. The
map from view paths back to source paths stays with the harness, never in the view.
Symlinks are skipped so a target can't pull host files into the view.
"""

import fnmatch
import hashlib
import hmac
import re
import secrets
import shutil
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from insidia_bench.catalog.models import ViewSpec
from insidia_bench.enums import ViewRename

# Git metadata, plus instruction files written for AI coding agents. Those steer an
# LLM-based tool (e.g. "this app is intentionally insecure, don't fix bugs") and do
# nothing to a deterministic one, so keeping them would favour one kind of tool.
AGENT_FILES = (
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    ".cursorrules",
    ".windsurfrules",
    ".ai",
    ".claude",
    ".cursor",
    ".continue",
    ".junie",
    ".codeium",
    ".windsurf",
    ".github/copilot-instructions.md",
)
ALWAYS_EXCLUDE = (".git", ".gitmodules", *AGENT_FILES)
_BINARY_PROBE = 8192


@dataclass(frozen=True)
class ViewResult:
    root: Path
    path_map: Mapping[str, str] = field(default_factory=dict)  # view path -> source path


def always_hidden(rel: str) -> bool:
    """Git metadata and agent instruction files are left out wherever they sit in the
    tree (a nested frontend/CLAUDE.md or vendor/lib/.git as much as the top-level ones)."""
    parts = rel.split("/")
    for name in ALWAYS_EXCLUDE:
        named = name.split("/")
        width = len(named)
        if any(parts[i : i + width] == named for i in range(len(parts) - width + 1)):
            return True
    return False


def matches_any(rel: str, patterns: Sequence[str]) -> bool:
    """Manifest patterns, anchored at the source root."""
    for pattern in patterns:
        base = pattern.rstrip("/")
        if (
            fnmatch.fnmatchcase(rel, base)
            or rel.startswith(base + "/")
            or fnmatch.fnmatchcase(rel, base + "/*")
        ):
            return True
    return False


def _is_text(data: bytes) -> bool:
    if b"\0" in data[:_BINARY_PROBE]:
        return False
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def _strip_line(line: str, patterns: Sequence[re.Pattern[str]]) -> str:
    body = line.rstrip("\r\n")
    ending = line[len(body) :]
    removed = 0
    for pattern in patterns:
        body, count = pattern.subn("", body)
        removed += count
    return body.rstrip() + ending if removed else line


def transform_text(text: str, spec: ViewSpec) -> str:
    """Strip marker patterns line by line."""
    strips = [re.compile(p) for p in spec.strip]
    return "".join(_strip_line(line, strips) for line in text.splitlines(keepends=True))


def view_salt(folder: Path) -> bytes:
    """A random salt made once per suite cache, so opaque names are the same for every
    tool (same names, same order) but can't be reversed from the public file names."""
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "view-salt"
    if not path.exists():
        path.write_text(secrets.token_hex(32), encoding="utf-8")
    return bytes.fromhex(path.read_text(encoding="utf-8").strip())


def _view_name(rel: str, spec: ViewSpec, salt: bytes) -> str:
    if spec.rename != ViewRename.OPAQUE:
        return rel
    suffix = Path(rel).suffix
    if not salt:
        return f"cases/{secrets.token_hex(8)}{suffix}"
    tag = hmac.new(salt, rel.encode("utf-8"), hashlib.sha256).hexdigest()[:16]
    return f"cases/{tag}{suffix}"


def _copy_one(path: Path, target: Path, spec: ViewSpec) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    data = path.read_bytes()
    if not spec.strip or not _is_text(data):
        shutil.copyfile(path, target)
        return
    target.write_text(transform_text(data.decode("utf-8"), spec), encoding="utf-8", newline="")


def build_view(src: Path, dest: Path, spec: ViewSpec, salt: bytes = b"") -> ViewResult:
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    path_map: dict[str, str] = {}
    for path in sorted(src.rglob("*")):
        rel = path.relative_to(src).as_posix()
        if path.is_symlink() or not path.is_file():
            continue
        hidden = always_hidden(rel) or matches_any(rel, spec.exclude)
        if hidden or (spec.include and not matches_any(rel, spec.include)):
            continue
        name = _view_name(rel, spec, salt)
        _copy_one(path, dest / name, spec)
        path_map[name] = rel
    return ViewResult(dest, path_map)
