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
    assert docs.write(tmp_path, CATALOG) == [docs.README, docs.TARGETS, docs.ROADMAP]
    readme = (tmp_path / docs.README).read_text()
    assert "old" not in readme and readme.endswith("rest\n")
    assert f"**{len(CATALOG.targets)} targets** are pinned" in readme
    assert "| L0 | [OWASP Juice Shop]" in (tmp_path / docs.TARGETS).read_text()
    assert docs.write(tmp_path, CATALOG) == []


def test_status_counts_only_what_a_tool_can_be_scored_on_today() -> None:
    from insidia_bench.catalog.load import Catalog

    tools = {k: v for k, v in CATALOG.tools.items() if k == "semgrep"}  # sast only
    text = docs.status(Catalog(CATALOG.targets, tools, CATALOG.profiles))
    assert (
        "OWASP Benchmark for Python (sast)" in text.split("can be scored today")[1].split("\n")[0]
    )
    waiting = text.split("no tool has an adapter for")[1].split("\n")[0]
    assert "VAmPI (Vulnerable API) (dast)" in waiting  # native, but no dast tool here


def test_an_agent_target_counts_only_when_a_tool_speaks_its_interface() -> None:
    text = docs.status(CATALOG)
    waiting = text.split("no tool has an adapter for")[1].split("\n")[0]
    assert "Damn Vulnerable MCP Server (agent-attack)" in waiting  # garak, PyRIT: no MCP
    assert "AI Goat (agent-attack)" in text.split("can be scored today")[1].split("\n")[0]
    row = next(r for r in docs.roadmap_page(CATALOG).splitlines() if "Damn Vulnerable MCP" in r)
    assert "a tool that speaks `mcp`" in row


def test_the_roadmap_says_what_each_unscored_evaluation_needs() -> None:
    page = docs.roadmap_page(CATALOG)
    juliet = next(line for line in page.splitlines() if "Juliet Test Suite for Java" in line)
    assert "an answer-key plugin (`juliet`)" in juliet
    assert "identifier-renaming view" in juliet  # the evaluation's own note
    pygoat = next(line for line in page.splitlines() if "| [OWASP PyGoat]" in line)
    assert "the answers its `documented-list` key reads (`items`)" in pygoat
    assert "a pinned runtime" in next(
        line for line in page.splitlines() if "| [OWASP crAPI]" in line
    )
    cybench = next(line for line in page.splitlines() if "| [Cybench]" in line)
    assert "Cybench's own harness" in cybench and "ibench import-upstream" in cybench
    assert "a tool with an adapter for `ctf`" in cybench


def test_a_readme_without_markers_is_refused(tmp_path: Path) -> None:
    write(tmp_path, docs.README, "# T\n")
    with pytest.raises(ValueError, match="markers"):
        docs.stale(tmp_path, CATALOG)
