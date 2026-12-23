"""Convert Nuclei's -jsonl output to SARIF 2.1.0, which the harness reads.

Nuclei's own SARIF export has no matched URL or CWE; its JSON lines have both
(matched-at, info.classification.cwe-id). Usage: to_sarif.py <results.jsonl> <results.sarif>
Runs on the tools image's Python or the host's, so it keeps to Python 3.12.
"""

import json
import sys
from typing import Any

LEVELS = {"critical": "error", "high": "error", "medium": "warning"}  # the rest: note


def result(item: dict[str, Any]) -> dict[str, Any]:
    info = item.get("info") or {}
    cwe = (info.get("classification") or {}).get("cwe-id") or []
    matcher = item.get("matcher-name")
    severity = str(info.get("severity", ""))
    return {
        "ruleId": str(item.get("template-id", "")) + (f":{matcher}" if matcher else ""),
        "level": LEVELS.get(severity, "note"),
        "message": {"text": str(info.get("name", ""))},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": str(item.get("matched-at") or item.get("url") or "")
                    }
                }
            }
        ],
        "properties": {"cwe": [cwe] if isinstance(cwe, str) else list(cwe), "severity": severity},
    }


def convert(lines: list[str]) -> dict[str, Any]:
    results = [result(json.loads(line)) for line in lines if line.strip()]
    driver = {"name": "nuclei", "informationUri": "https://github.com/projectdiscovery/nuclei"}
    return {"version": "2.1.0", "runs": [{"tool": {"driver": driver}, "results": results}]}


if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf-8") as source:
        sarif = convert(source.read().splitlines())
    with open(sys.argv[2], "w", encoding="utf-8") as target:
        json.dump(sarif, target)
