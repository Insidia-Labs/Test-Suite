"""Shared test helpers. Fixtures mimic upstream file formats checked at the pinned commits."""

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from itsuite.keys.base import KeyContext
from itsuite.models import Variant

SUITE_ROOT = Path(__file__).resolve().parents[1]


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "docker: needs a Docker daemon and network (opt-in)")


RUN_DEFAULTS: dict[str, Any] = {
    "run_id": "run1",
    "tool": "fake",
    "tool_version": "1",
    "target": "t",
    "level": "L2",
    "contamination": "high",
    "mode": "sast",
    "variant": "default",
    "task": "",
    "status": "ok",
    "exit_code": 0,
    "duration_s": 1.0,
    "sealed": False,
    "key_name": "",
    "key_digest": "",
    "source_commit": "c" * 40,
    "output_format": "sarif",
    "output_file": "results.sarif",
    "cwe_mode": "family",
    "line_tolerance": 0,
    "roots": ["/view"],
    "path_map": "",
    "observations": {},
    "wall_seconds": 60,
    "budget_usd": 0.0,
    "budget_tokens": 0,
    "tool_version_reported": "",
    "finished_at": "2026-12-21T00:00:00+00:00",
}


def run_json(**fields: Any) -> str:
    """A complete run.json, as the harness writes it, with the given fields changed."""
    return json.dumps({**RUN_DEFAULTS, **fields})


def write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


@pytest.fixture
def ctx_for(tmp_path: Path) -> Callable[..., KeyContext]:
    def make(
        variant: str = "default",
        positive: bool | None = None,
        task: str = "",
        flag: str = "",
        rotation: dict[str, str] | None = None,
        **params: Any,
    ) -> KeyContext:
        variant_spec = Variant(variant, positive)
        return KeyContext(
            "t", tmp_path, variant_spec, "c" * 40, params, task, flag=flag, rotation=rotation or {}
        )

    return make


def sarif(results: list[dict[str, Any]], rules: list[dict[str, Any]] | None = None) -> str:
    return json.dumps(
        {
            "version": "2.1.0",
            "runs": [
                {"tool": {"driver": {"name": "fake", "rules": rules or []}}, "results": results}
            ],
        }
    )


def result(
    rule: str, path: str = "", line: int | None = None, url: str = "", tags: list[str] | None = None
) -> dict[str, Any]:
    location: dict[str, Any] = {"physicalLocation": {"artifactLocation": {"uri": url or path}}}
    if line is not None:
        location["physicalLocation"]["region"] = {"startLine": line}
    return {
        "ruleId": rule,
        "message": {"text": rule},
        "locations": [location],
        "properties": {"tags": tags or []},
    }
