"""Write the answer data for an SCA target: what OSV knows about its pinned dependencies.

OSV has no versions, so its answers are taken once, dated and committed; the key is then
pinned by git like any other answer file. Taking them again changes the key, which needs a
new suite version (METHODOLOGY 1.4).

Reads every ``requirements*.txt`` the checkout tracks, keeps exact pins (``name==version``),
asks OSV which advisories affect each, and merges the advisories that are aliases of each
other (a PYSEC and a GHSA record for one CVE) into one case per dependency file.

Usage: uv run python scripts/osv_snapshot.py <checkout> <out.json>
"""

import json
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

API = "https://api.osv.dev/v1"
USER_AGENT = "insidia-bench osv-snapshot"
BATCH = 500
_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([^\s;#]+)")


def normalized(name: str) -> str:
    """PEP 503: one spelling per package."""
    return re.sub(r"[-_.]+", "-", name).lower()


def pins(checkout: Path) -> list[tuple[str, str, str]]:
    """(file, package, version) for every exact pin in the tracked requirements files."""
    tracked = subprocess.run(
        ["git", "-C", str(checkout), "ls-files", "*requirements*.txt"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()
    found = []
    for name in sorted(tracked):
        for line in (checkout / name).read_text(encoding="utf-8").splitlines():
            match = _PIN.match(line.strip())
            if match:
                found.append((name, normalized(match.group(1)), match.group(2)))
    return found


def _fetch(request: urllib.request.Request) -> Any:
    """The JSON answer, tried three times: hundreds of these run back to back."""
    for attempt in range(3):
        try:
            with urllib.request.urlopen(request, timeout=120) as response:
                return json.load(response)
        except urllib.error.URLError:
            if attempt == 2:
                raise
            time.sleep(2 * (attempt + 1))
    raise AssertionError("unreachable")


def _post(path: str, body: dict[str, Any]) -> Any:
    data = json.dumps(body).encode("utf-8")
    headers = {"User-Agent": USER_AGENT, "Content-Type": "application/json"}
    return _fetch(urllib.request.Request(f"{API}/{path}", data=data, headers=headers))


def _get(path: str) -> Any:
    return _fetch(urllib.request.Request(f"{API}/{path}", headers={"User-Agent": USER_AGENT}))


def affecting(packages: Sequence[tuple[str, str]]) -> list[list[str]]:
    """The OSV ids affecting each (package, version), in order."""
    ids: list[list[str]] = []
    for start in range(0, len(packages), BATCH):
        chunk = packages[start : start + BATCH]
        queries = [{"package": {"name": n, "ecosystem": "PyPI"}, "version": v} for n, v in chunk]
        results = _post("querybatch", {"queries": queries})["results"]
        ids += [sorted(v["id"] for v in result.get("vulns", [])) for result in results]
    return ids


def _groups(ids: Iterable[str], records: dict[str, Any]) -> list[set[str]]:
    """Advisories that name each other as aliases, merged."""
    groups: list[set[str]] = []
    for vuln_id in ids:
        names = {vuln_id, *records[vuln_id].get("aliases", [])}
        joined = [g for g in groups if g & names]
        for group in joined:
            groups.remove(group)
            names |= group
        groups.append(names)
    return groups


def _case(
    file: str, package: str, version: str, ids: set[str], records: dict[str, Any]
) -> dict[str, Any]:
    known = [records[i] for i in sorted(ids) if i in records]
    cwes = sorted(
        {
            int(c.removeprefix("CWE-"))
            for r in known
            for c in r.get("database_specific", {}).get("cwe_ids", [])
        }
    )
    summary = next((r["summary"] for r in known if r.get("summary")), "")
    return {
        "file": file,
        "package": package,
        "version": version,
        "ids": sorted(ids),
        "cwes": cwes,
        "summary": summary,
    }


def snapshot(checkout: Path) -> dict[str, Any]:
    found = pins(checkout)
    unique = sorted({(p, v) for _, p, v in found})
    by_pin = dict(zip(unique, affecting(unique), strict=True))
    wanted = sorted({i for ids in by_pin.values() for i in ids})
    with ThreadPoolExecutor(max_workers=8) as pool:
        records = dict(zip(wanted, pool.map(lambda i: _get(f"vulns/{i}"), wanted), strict=True))
    cases = [
        _case(file, package, version, group, records)
        for file, package, version in found
        for group in _groups(by_pin[(package, version)], records)
    ]
    commit = subprocess.run(
        ["git", "-C", str(checkout), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    return {
        "source": "OSV (api.osv.dev): advisories affecting each exact pin, PyPI ecosystem",
        "taken": datetime.now(UTC).strftime("%Y-%m-%d"),
        "commit": commit,
        "pins": len(found),
        "cases": cases,
    }


def main(argv: Sequence[str]) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    data = snapshot(Path(argv[0]))
    Path(argv[1]).write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
    print(f"{data['pins']} pins, {len(data['cases'])} cases, taken {data['taken']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
