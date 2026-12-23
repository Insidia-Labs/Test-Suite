"""The docs' catalog facts are written from the catalog and kept in step with it."""

from pathlib import Path

import pytest

from conftest import SUITE_ROOT, write
from insidia_bench.catalog import docs
from insidia_bench.catalog.load import load_catalog

CATALOG = load_catalog(SUITE_ROOT)


def test_the_repo_docs_match_the_catalog() -> None:
    assert docs.stale(SUITE_ROOT, CATALOG) == []


def test_write_fills_the_status_block_and_the_target_page(tmp_path: Path) -> None:
    write(tmp_path, docs.README, f"# T\n{docs.STATUS_START}\nold\n{docs.STATUS_END}\nrest\n")
    assert docs.write(tmp_path, CATALOG) == [docs.README, docs.TARGETS]
    readme = (tmp_path / docs.README).read_text()
    assert "old" not in readme and readme.endswith("rest\n")
    assert f"**{len(CATALOG.targets)} targets**" in readme
    assert "| L0 | [OWASP Juice Shop]" in (tmp_path / docs.TARGETS).read_text()
    assert docs.write(tmp_path, CATALOG) == []


def test_a_readme_without_markers_is_refused(tmp_path: Path) -> None:
    write(tmp_path, docs.README, "# T\n")
    with pytest.raises(ValueError, match="markers"):
        docs.stale(tmp_path, CATALOG)
