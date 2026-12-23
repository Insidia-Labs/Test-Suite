"""Convert TruffleHog's --json output (one object per line) to SARIF 2.1.0.

Every TruffleHog result is a hard-coded credential (CWE-798) at a file and line.
Usage: to_sarif.py <results.jsonl> <results.sarif>
Runs on the tools image's Python or the host's, so it keeps to Python 3.12.
"""

import json
import sys
import urllib.parse
from typing import Any


def result(item: dict[str, Any]) -> dict[str, Any]:
    source = ((item.get("SourceMetadata") or {}).get("Data") or {}).get("Filesystem") or {}
    path = str(source.get("file", "")).removeprefix("./")
    line = source.get("line")
    location: dict[str, Any] = {"artifactLocation": {"uri": urllib.parse.quote(path, safe="/")}}
    if isinstance(line, int):
        location["region"] = {"startLine": line, "endLine": line}
    return {
        "ruleId": str(item.get("DetectorName", "")),
        "message": {"text": "verified" if item.get("Verified") else "unverified"},
        "locations": [{"physicalLocation": location}],
        "properties": {"cwe": ["CWE-798"]},
    }


def convert(lines: list[str]) -> dict[str, Any]:
    results = [result(json.loads(line)) for line in lines if line.strip()]
    driver = {
        "name": "trufflehog",
        "informationUri": "https://github.com/trufflesecurity/trufflehog",
    }
    return {"version": "2.1.0", "runs": [{"tool": {"driver": driver}, "results": results}]}


if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf-8") as source:
        sarif = convert(source.read().splitlines())
    with open(sys.argv[2], "w", encoding="utf-8") as target:
        json.dump(sarif, target)
