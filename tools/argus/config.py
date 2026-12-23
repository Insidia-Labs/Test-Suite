"""Write insidia.yaml for one Argus L1 scan of a live URL, in the current folder.

Usage: config.py <target_url> <kind> <method> <input_dir>
The config is written here rather than by `insidia init`, which only accepts local hosts.
In a sealed run the target is the suite's gateway (e.g. ibench-gateway-web-80), an isolated
lab host, so it is listed in scope with authorized: true; that is the scope setting Argus
asks for before it scans a non-local host. Session cookies from the target's setup
(input/auth.json, the same file every tool gets) are sent as a Cookie header.
Runs on the host's or the tools image's Python, so it keeps to Python 3.12.
"""

import json
import pathlib
import sys
import urllib.parse

LOCAL = ("127.0.0.1", "::1", "localhost")


def config(url: str, kind: str, method: str, input_dir: str) -> str:
    host = urllib.parse.urlparse(url).hostname or ""
    scope = [f"  - host: {json.dumps(h)}" for h in sorted(LOCAL)]
    if host not in LOCAL:
        scope.append(f"  - host: {json.dumps(host)}\n    authorized: true")
    auth = pathlib.Path(input_dir, "auth.json") if input_dir else None
    cookies = json.loads(auth.read_text()).get("cookies", {}) if auth and auth.exists() else {}
    headers = []
    if cookies:
        value = "; ".join(f"{k}={v}" for k, v in cookies.items())
        headers = ["    headers:", f"      Cookie: {json.dumps(value)}"]
    target = ["  app:", f"    kind: {kind}", f"    url: {json.dumps(url)}", f"    method: {method}"]
    limits = ["    rate_limit:", "      rps: 5", "      concurrency: 1"]
    head = ["version: 1", "policy: L1", "coverage: standard", "scope:"]
    return "\n".join([*head, *scope, "targets:", *target, *headers, *limits]) + "\n"


if __name__ == "__main__":
    pathlib.Path("insidia.yaml").write_text(config(*sys.argv[1:5]))
