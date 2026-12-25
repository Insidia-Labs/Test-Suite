"""Every pin the suite depends on, in one lock file, and checks that each still resolves.

Pins live in many places: target commits and archive hashes, tool installs, the model
revision, base-image digests, a Debian snapshot date, pip constraints, image digests in
Dockerfiles and adapter scripts, and the harness's own helper images. ``ibench lock``
gathers them into ``suite.lock.json``, one line per pin, with a digest of the whole
set. A pin change then shows up as a diff, and CI fails when the lock file is out of
date. ``ibench lock --keys`` also pins each answer key's digest, so a key built on
another machine must come out the same (CI can't build keys: it has no sources). The
lock also records the suite version, and a version, once recorded, keeps its rules and
answer keys: changing either needs a new version.
``ibench lock --online`` asks upstream whether each pin still resolves (a force-pushed
commit, a deleted release or image, a yanked package), and tells "gone" apart from
"couldn't check".
"""

import hashlib
import json
import os
import re
import subprocess
import tempfile
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from insidia_bench import FREEZE_DATE, __version__
from insidia_bench.catalog.load import Catalog
from insidia_bench.catalog.models import ModelSpec, TargetSpec, ToolSpec
from insidia_bench.enums import InstallKind, PinKind, PinStatus, SourceKind
from insidia_bench.process import Runner
from insidia_bench.provenance import LOCK_FILE, pinned_keys
from insidia_bench.setup import apt_pin, images

__all__ = ["LOCK_FILE"]
USER_AGENT = "insidia-bench-lock (pin check)"


@dataclass(frozen=True, order=True)
class Pin:
    kind: PinKind
    ref: str  # url@commit, url, image@digest, name==version, repo@revision, timestamp
    used_by: str
    sha256: str = ""  # archives: the content hash the fetcher checks


@dataclass(frozen=True)
class Freeze:
    """A suite version and what it froze: METHODOLOGY.md's rules (sections 1 to 3; the
    known limits may change any time), by SHA-256, and the date. A version without a
    date is still being made, and may still change."""

    version: str
    frozen: str
    methodology: str


@dataclass(frozen=True)
class Problem:
    pin: Pin
    status: PinStatus
    detail: str


def collect(catalog: Catalog, root: Path) -> list[Pin]:
    """Every pin, sorted and without duplicates."""
    pins: set[Pin] = {
        Pin(PinKind.IMAGE, images.GATEWAY_IMAGE, "harness gateway"),
        Pin(PinKind.IMAGE, images.PROBE_IMAGE, "harness probes"),
        Pin(PinKind.IMAGE, images.PROXY_IMAGE, "harness egress proxy (sealed runs)"),
        Pin(PinKind.IMAGE, images.BASE_IMAGE, "harness tools image"),
        Pin(PinKind.PYPI, f"uv=={images.UV_VERSION}", "harness tools image"),
    }
    for target in catalog.targets.values():
        pins.update(_target_pins(target, root))
    for tool in catalog.tools.values():
        pins.update(_tool_pins(tool))
    for model in catalog.models.values():
        pins.update(_model_pins(model))
    pins.update(_file_pins(root))
    return sorted(pins)


def _target_pins(target: TargetSpec, root: Path) -> list[Pin]:
    who, source = f"target {target.id}", target.source
    pins = (
        [Pin(PinKind.GIT, f"{source.url}@{source.commit}", who)]
        if source.kind == SourceKind.GIT
        else [Pin(PinKind.ARCHIVE, source.url, who, source.sha256)]
    )
    if target.prepare is not None:
        pins.append(Pin(PinKind.IMAGE, target.prepare.image, f"{who} prepare"))
    runtime = target.runtime
    if runtime is None:
        return pins
    if runtime.apt_snapshot:
        pins.append(Pin(PinKind.APT_SNAPSHOT, runtime.apt_snapshot, who))
    pins += [
        Pin(PinKind.IMAGE, f"{image}@{digest}", who)
        for image, digest in apt_pin.base_images(runtime, root).items()
    ]
    if runtime.pip_constraints:
        path = root / runtime.pip_constraints.removeprefix("suite:")
        pins += [Pin(PinKind.PYPI, pin, who) for pin in apt_pin.read_pins(path)]
    return pins


_GIT_PACKAGE = re.compile(r"git\+(?P<url>https://[^@#\s]+)@(?P<commit>[0-9a-f]{40})")


def _tool_pins(tool: ToolSpec) -> list[Pin]:
    install, who = tool.install, f"tool {tool.id}"
    if install is None:
        return []
    if install.kind in (InstallKind.ARCHIVE, InstallKind.BINARY):
        return [Pin(PinKind.ARCHIVE, install.url, who, install.sha256)]
    if install.kind == InstallKind.DOCKER:
        return [Pin(PinKind.IMAGE, install.image, who)]
    pins = []
    for package in install.packages:
        git = _GIT_PACKAGE.search(package)
        pins.append(
            Pin(PinKind.GIT, f"{git['url']}@{git['commit']}", who)
            if git
            else Pin(PinKind.PYPI, package, who)
        )
    return pins


def _model_pins(model: ModelSpec) -> list[Pin]:
    who = f"model {model.id}"
    return [
        Pin(PinKind.HF_MODEL, f"{model.repo}@{model.revision}", who),
        Pin(PinKind.PYPI, model.server_package, who),
    ]


_IMAGE_REF = re.compile(r"[\w./-]+:[\w.-]+@sha256:[0-9a-f]{64}")
_COMMIT_VAR = re.compile(r'^commit="([0-9a-f]{40})"', re.MULTILINE)
_GIT_URL = re.compile(r"https://\S+?\.git\b")
_URL_VAR = re.compile(r'^url="(https://[^"]+)"', re.MULTILINE)
_SHA_VAR = re.compile(r'^sha256="([0-9a-f]{64})"', re.MULTILINE)


def _file_pins(root: Path) -> list[Pin]:
    """Image digests in the suite's Dockerfiles and adapter scripts, a script's pinned
    ``commit="..."`` together with the git URL it clones (Nuclei's templates), and a
    script's ``url="..."`` with the ``sha256="..."`` of what it serves (Semgrep's rules)."""
    files = sorted((root / "targets").glob("**/Dockerfile")) + sorted(
        (root / "tools").glob("**/*.sh")
    )
    pins = []
    for path in files:
        text, who = path.read_text(encoding="utf-8"), path.relative_to(root).as_posix()
        pins += [Pin(PinKind.IMAGE, ref, who) for ref in _IMAGE_REF.findall(text)]
        file_url, sha = _URL_VAR.search(text), _SHA_VAR.search(text)
        if file_url and sha:
            pins.append(Pin(PinKind.FILE, file_url.group(1), who, sha.group(1)))
        commit, url = _COMMIT_VAR.search(text), _GIT_URL.search(text)
        if commit and url:
            pins.append(Pin(PinKind.GIT, f"{url.group(0)}@{commit.group(1)}", who))
    return pins


def _row(pin: Pin) -> dict[str, str]:
    row = {"kind": pin.kind, "ref": pin.ref, "used_by": pin.used_by}
    return {**row, "sha256": pin.sha256} if pin.sha256 else row


def _line(pin: Pin) -> str:
    return f"{pin.kind} {pin.ref} ({pin.used_by})"


_FROZEN_SECTIONS_END = "\n## 4. Known limits"


def current_freeze(root: Path) -> Freeze:
    """This checkout's version, freeze date and the hash of its methodology's rules."""
    text = (root / "METHODOLOGY.md").read_text(encoding="utf-8")
    rules = text.split(_FROZEN_SECTIONS_END, 1)[0]
    return Freeze(__version__, FREEZE_DATE, hashlib.sha256(rules.encode("utf-8")).hexdigest())


def recorded_freeze(root: Path) -> Freeze | None:
    path = root / LOCK_FILE
    suite = json.loads(path.read_text(encoding="utf-8")).get("suite") if path.is_file() else None
    return Freeze(**suite) if suite else None


def _version(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in text.split("."))


def freeze_problems(root: Path, current: Freeze, keys: Mapping[str, str]) -> list[str]:
    """Why the lock file can't take this methodology and these keys: a frozen version
    keeps its rules and pinned answer keys (new keys are fine), and the next version
    must be newer."""
    recorded = recorded_freeze(root)
    if recorded is None or not recorded.frozen:
        return []
    if recorded.version != current.version:
        if _version(current.version) > _version(recorded.version):
            return []
        return [f"version {current.version} is not newer than {recorded.version}"]
    problems = []
    if (recorded.methodology, recorded.frozen) != (current.methodology, current.frozen):
        problems.append(f"METHODOLOGY.md's rules or freeze date changed under {current.version}")
    pinned = pinned_keys(root)
    changed = sorted(n for n in pinned if keys.get(n, pinned[n]) != pinned[n])
    if changed:
        problems.append(f"answer keys changed under {current.version}: {', '.join(changed)}")
    if problems:
        problems.append(
            f"{current.version} was frozen on {recorded.frozen}: give the suite a new version "
            "(pyproject.toml, src/insidia_bench/__init__.py and METHODOLOGY.md)"
        )
    return problems


def write(root: Path, pins: Iterable[Pin], keys: Mapping[str, str], freeze: Freeze) -> str:
    """Write the lock file: the suite version, then one pin and one answer-key digest per
    line so a change is a one-line diff. Return the digest of all three."""
    rows = [json.dumps(_row(pin), sort_keys=True) for pin in sorted(set(pins))]
    key_rows = [f"{name} {value}" for name, value in sorted(keys.items())]
    suite = json.dumps(vars(freeze), sort_keys=True)
    digest = hashlib.sha256("\n".join([suite, *rows, *key_rows]).encode("utf-8")).hexdigest()
    body = ",\n  ".join(rows)
    note = "Written by ibench lock (keys: ibench lock --keys). Do not edit."
    text = (
        f'{{\n "note": "{note}",\n "digest": "{digest}",\n "suite": {suite},\n'
        f' "pins": [\n  {body}\n ]'
    )
    if keys:
        entries = ",\n  ".join(f"{json.dumps(n)}: {json.dumps(v)}" for n, v in sorted(keys.items()))
        text += f',\n "keys": {{\n  {entries}\n }}'
    (root / LOCK_FILE).write_text(text + "\n}\n", encoding="utf-8")
    return digest


def stale(root: Path, pins: Iterable[Pin]) -> list[str]:
    """What differs between the lock file and the pins: added pins first, then removed."""
    path = root / LOCK_FILE
    if not path.is_file():
        return [f"{LOCK_FILE} is missing"]
    rows = json.loads(path.read_text(encoding="utf-8"))["pins"]
    locked = {Pin(**{**row, "kind": PinKind(row["kind"])}) for row in rows}
    current = set(pins)
    return [f"+ {_line(p)}" for p in sorted(current - locked)] + [
        f"- {_line(p)}" for p in sorted(locked - current)
    ]


FILE_LIMIT = 64 << 20  # a pinned data file larger than this is a mistake


def http_body(url: str, limit: int) -> bytes:
    """What a GET answers with, up to ``limit`` bytes (one more, to tell it was cut)."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    # the URLs are pinned https refs from the suite's own adapter scripts
    with urllib.request.urlopen(request, timeout=60) as response:  # nosec B310
        return bytes(response.read(limit + 1))


def check_file(pin: Pin) -> tuple[PinStatus, str]:
    """A file an upstream serves without versions still resolves only if its content is
    the pinned content."""
    try:
        body = http_body(pin.ref, FILE_LIMIT)
    except urllib.error.HTTPError as exc:
        return _from_status(exc.code)
    if len(body) > FILE_LIMIT:
        return PinStatus.ERROR, f"larger than {FILE_LIMIT >> 20} MiB"
    got = hashlib.sha256(body).hexdigest()
    return (
        (PinStatus.OK, "")
        if got == pin.sha256
        else (PinStatus.MISSING, f"changed upstream ({got[:12]})")
    )


def http_status(url: str) -> int:
    """The status a GET answers with, reading at most one byte of the body."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Range": "bytes=0-0"})
    try:
        # the URLs are pinned https refs, or built here for PyPI, Hugging Face and
        # snapshot.debian.org
        with urllib.request.urlopen(request, timeout=30) as response:  # nosec B310
            return int(response.status)
    except urllib.error.HTTPError as exc:
        return exc.code


def _from_status(code: int) -> tuple[PinStatus, str]:
    if code in (200, 206):
        return PinStatus.OK, ""
    return (PinStatus.MISSING if code in (404, 410) else PinStatus.ERROR), f"HTTP {code}"


def check_pypi(pin: Pin) -> tuple[PinStatus, str]:
    name, version = pin.ref.split("==", 1)
    name = re.sub(r"\[.*\]", "", name).strip()
    return _from_status(http_status(f"https://pypi.org/pypi/{name}/{version.strip()}/json"))


def check_hf_model(pin: Pin) -> tuple[PinStatus, str]:
    repo, revision = pin.ref.rsplit("@", 1)
    return _from_status(
        http_status(f"https://huggingface.co/api/models/{repo}/revision/{revision}")
    )


def check_archive(pin: Pin) -> tuple[PinStatus, str]:
    return _from_status(http_status(pin.ref))


def check_apt_snapshot(pin: Pin) -> tuple[PinStatus, str]:
    return _from_status(http_status(f"http://snapshot.debian.org/archive/debian/{pin.ref}/"))


_GIT_GONE = (
    "not our ref",
    "couldn't find remote ref",
    "repository not found",
    "could not read username",
    "not found",
)


def check_git(pin: Pin, runner: Runner = subprocess.run) -> tuple[PinStatus, str]:
    """Fetch only the pinned commit object (no trees or files) into a throwaway repo."""
    url, commit = pin.ref.rsplit("@", 1)
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}  # a gone repo asks for a login
    with tempfile.TemporaryDirectory() as tmp:
        runner(["git", "init", "-q", "--bare", tmp], capture_output=True, text=True, check=False)
        fetch = ["git", "-C", tmp, "fetch", "-q", "--depth=1", "--filter=tree:0", url, commit]
        done = runner(fetch, capture_output=True, text=True, check=False, timeout=180, env=env)
    if done.returncode == 0:
        return PinStatus.OK, ""
    lines = (done.stderr or "").strip().splitlines()
    detail = lines[-1] if lines else f"git exit {done.returncode}"
    gone = any(g in detail.lower() for g in _GIT_GONE)
    return (PinStatus.MISSING if gone else PinStatus.ERROR), detail


def check_image(pin: Pin, runner: Runner = subprocess.run) -> tuple[PinStatus, str]:
    done = runner(
        ["docker", "buildx", "imagetools", "inspect", pin.ref],
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    if done.returncode == 0:
        return PinStatus.OK, ""
    lines = (done.stderr or "").strip().splitlines()
    detail = lines[-1] if lines else f"docker exit {done.returncode}"
    gone = "not found" in detail.lower() or "manifest unknown" in detail.lower()
    return (PinStatus.MISSING if gone else PinStatus.ERROR), detail


Checker = Callable[[Pin], tuple[PinStatus, str]]
CHECKERS: Mapping[PinKind, Checker] = {
    PinKind.GIT: check_git,
    PinKind.ARCHIVE: check_archive,
    PinKind.FILE: check_file,
    PinKind.IMAGE: check_image,
    PinKind.PYPI: check_pypi,
    PinKind.HF_MODEL: check_hf_model,
    PinKind.APT_SNAPSHOT: check_apt_snapshot,
}


def check_online(
    pins: Sequence[Pin], checkers: Mapping[PinKind, Checker] | None = None, workers: int = 8
) -> list[Problem]:
    """Check each distinct pin once; report every pin whose check didn't come back ok."""
    table = checkers or CHECKERS
    groups: dict[tuple[PinKind, str], list[Pin]] = {}
    for pin in pins:
        groups.setdefault((pin.kind, pin.ref), []).append(pin)

    def one(pin: Pin) -> tuple[PinStatus, str]:
        try:
            return table[pin.kind](pin)
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            return PinStatus.ERROR, str(exc) or type(exc).__name__

    firsts = [group[0] for group in groups.values()]
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(one, firsts))
    return [
        Problem(pin, status, detail)
        for group, (status, detail) in zip(groups.values(), results, strict=True)
        if status != PinStatus.OK
        for pin in group
    ]
