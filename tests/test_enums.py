"""Enums: one home for every closed vocabulary, with the same strings on disk as before."""

import enum
import importlib
import inspect
import json
import pkgutil

import pytest

import insidia_bench
from insidia_bench import enums
from insidia_bench.keys.base import AnswerKey, Case, Location, digest


@pytest.mark.parametrize(
    ("kind", "values"),
    [
        (
            enums.RunStatus,
            {
                "ok",
                "no-output",
                "error",
                "timeout",
                "tool-missing",
                "target-error",
                "setup-error",
                "harness-error",
                "key-error",
                "unreadable-output",
                "incomplete",
            },
        ),
        (enums.MatchKind, {"token", "location", "flag", "challenge", "advisory"}),
        (enums.SourceKind, {"git", "archive"}),
        (enums.InstallKind, {"archive", "binary", "pip", "docker"}),
        (enums.ToolStatus, {"available", "not-yet-available"}),
        (enums.TargetProtocol, {"http", "tcp"}),
        (enums.CweMode, {"strict", "family", "any"}),
        (enums.ViewRename, {"", "opaque"}),
        (enums.Verdict, {"real", "not-real"}),
        (enums.ScoreGrouping, {"capability", "level", "target"}),
        (enums.PinKind, {"git", "archive", "file", "image", "pypi", "apt-snapshot", "hf-model"}),
        (enums.PinStatus, {"ok", "missing", "error"}),
    ],
)
def test_enum_values_are_the_strings_manifests_and_records_use(
    kind: type[enum.StrEnum], values: set[str]
) -> None:
    assert {member.value for member in kind} == values


def test_enum_members_serialize_as_their_plain_strings() -> None:
    record = {"status": enums.RunStatus.TARGET_ERROR, "match": enums.MatchKind.FLAG}
    assert json.dumps(record) == '{"status": "target-error", "match": "flag"}'


def test_key_digest_is_unchanged_by_enum_match_kinds() -> None:
    """Sealed keys are stored under this digest; it must not move when types change."""
    location = Location("app/db.py", 3, 5, "/login")
    case = Case("c1", True, (89,), (location,), "sqli")
    key = AnswerKey("demo", "default", "demo-key", enums.MatchKind.TOKEN, "a" * 40, (case,))
    assert digest(key) == "9f6a19d6d0f4ab54cf414a5a60e387166d75c46d293db5107f7a1964249fcda5"


def test_every_enum_in_the_package_is_defined_in_enums() -> None:
    elsewhere = []
    for info in pkgutil.walk_packages(insidia_bench.__path__, "insidia_bench."):
        if info.name == "insidia_bench.enums":
            continue
        module = importlib.import_module(info.name)
        for name, value in inspect.getmembers(module, inspect.isclass):
            if issubclass(value, enum.Enum) and value.__module__ == info.name:
                elsewhere.append(f"{info.name}.{name}")
    assert elsewhere == []
