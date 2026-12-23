"""Write ZAP's automation plan: spider, passive and active scan, SARIF report.

Usage: plan.py <target_url> <plan_path> <wall_seconds> <input_dir>
Runs on the host's or the tools image's Python, so it keeps to Python 3.12.
"""

import json
import pathlib
import sys


def plan(url: str, wall_seconds: int, input_dir: str) -> dict[str, object]:
    minutes = max(1, wall_seconds // 60 - 5)
    auth_file = pathlib.Path(input_dir, "auth.json") if input_dir else None
    auth = json.loads(auth_file.read_text()) if auth_file and auth_file.exists() else {}
    # An OpenAPI document from the target's setup is input every tool gets (ADAPTERS.md rule 3).
    openapi = (
        [{"type": "openapi", "parameters": {"apiUrl": auth["openapi_url"], "targetUrl": url}}]
        if auth.get("openapi_url")
        else []
    )
    report = {"template": "sarif-json", "reportDir": "/zap/wrk", "reportFile": "results.sarif"}
    return {
        "env": {
            "contexts": [{"name": "target", "urls": [url]}],
            "parameters": {"failOnError": True, "progressToStdout": True},
        },
        "jobs": [
            *openapi,
            {"type": "spider", "parameters": {"maxDuration": max(1, minutes // 4)}},
            {"type": "passiveScan-wait"},
            {"type": "activeScan", "parameters": {"maxScanDurationInMins": max(1, minutes // 2)}},
            {"type": "report", "parameters": report},
        ],
    }


if __name__ == "__main__":
    url, path, wall, input_dir = sys.argv[1:5]
    # JSON is valid YAML
    pathlib.Path(path).write_text(json.dumps(plan(url, int(wall), input_dir)))
