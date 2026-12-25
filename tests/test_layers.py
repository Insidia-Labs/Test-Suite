"""Packages depend downwards only: catalog and keys know nothing of setting up, running,
scoring or reporting; setup and scoring know nothing of running or reporting."""

import ast
from pathlib import Path

import pytest

from conftest import SUITE_ROOT

SRC = SUITE_ROOT / "src" / "insidia_bench"
FORBIDDEN = {
    "catalog": ("setup", "run", "scoring", "report"),
    "keys": ("setup", "run", "scoring", "report"),
    "setup": ("run", "scoring", "report"),
    "scoring": ("run", "report", "setup"),
}


def _imports(path: Path) -> set[str]:
    found = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.ImportFrom) and node.module:
            names = [node.module, *(f"{node.module}.{a.name}" for a in node.names)]
            found.update(names)
    return found


@pytest.mark.parametrize("package", sorted(FORBIDDEN))
def test_a_package_imports_only_the_layers_below_it(package: str) -> None:
    banned = tuple(f"insidia_bench.{name}" for name in FORBIDDEN[package])
    files = list((SRC / package).rglob("*.py"))
    assert files, f"no package {package} under {SRC}"  # a wrong path must not pass silently
    wrong = sorted(
        f"{path.relative_to(SRC)} imports {name}"
        for path in files
        for name in _imports(path)
        if name.startswith(banned)
    )
    assert wrong == []
