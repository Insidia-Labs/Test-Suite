"""Where the suite keeps things: its root, caches, results and the views tools read."""

import os
import re
from dataclasses import dataclass
from pathlib import Path

from insidia_bench.catalog.models import Source
from insidia_bench.keys.base import KeyStore
from insidia_bench.provenance import pinned_keys


@dataclass(frozen=True)
class SuitePaths:
    root: Path

    @property
    def cache(self) -> Path:
        return self.root / ".cache"

    @property
    def results(self) -> Path:
        return self.root / "results"

    @property
    def keys(self) -> KeyStore:
        return KeyStore(self.cache / "keys", pinned_keys(self.root))

    @property
    def views(self) -> Path:
        """Where tool views are built: outside the suite's git repo by default. Some tools
        (OSV-Scanner) honour the .gitignore of an enclosing repo, and the suite's repo
        ignores .cache/, so a view inside it would look empty to them."""
        configured = os.environ.get("IBENCH_VIEWS_DIR")
        return (
            Path(configured) if configured else Path.home() / ".cache" / "insidia-bench" / "views"
        )

    def private(self, run_name: str) -> Path:
        """Harness-only files for one run (path map, isolated compose with the flag).
        Kept outside the run folder the tool works in."""
        folder = self.cache / "private" / run_name
        folder.mkdir(parents=True, exist_ok=True)
        return folder

    def running_lock(self, run_name: str) -> Path:
        """Locked by a run while its target and sealed network are up. The kernel drops the
        lock when the run ends or is killed, so ibench clean can tell the two apart."""
        return self.cache / "private" / run_name / "running.lock"

    def source_dir(self, source: Source) -> Path:
        slug = re.sub(r"[^a-z0-9]+", "-", source.url.lower().removesuffix(".git")).strip("-")
        return self.cache / "src" / f"{slug[-60:]}-{(source.commit or source.sha256)[:12]}"
