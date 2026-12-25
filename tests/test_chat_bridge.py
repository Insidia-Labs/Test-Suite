"""tools/chat_bridge.py: an OpenAI-compatible chat endpoint in front of a TCP chat bot,
for attack tools that only speak HTTP chat."""

import importlib.util
import json
import socketserver
import threading
import time
import urllib.request
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import ModuleType

import pytest

from conftest import SUITE_ROOT

QUIET = 1.0  # the bridge's quiet limit in these tests


def _bridge() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "chat_bridge", SUITE_ROOT / "tools" / "chat_bridge.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Bot(socketserver.StreamRequestHandler):
    """Like AI Goat's bots: greets with a prompt, then answers each line and prompts again
    until the client leaves, keeping the connection open. "slow" is answered in parts, each
    pause shorter than the bridge's quiet limit; "silence" gets "thinking..." and nothing
    more, as when challenge 2's handler dies."""

    def handle(self) -> None:
        self.wfile.write(b"Welcome to the bot\n > ")
        for raw in self.rfile:
            line = raw.decode().strip()
            self.wfile.write(b" [bot] thinking...\n")
            self.wfile.flush()
            if line == "silence":
                continue
            for part in ("one", "two", "three") if line == "slow" else ():
                time.sleep(QUIET * 0.4)
                self.wfile.write(f"{part}\n".encode())
                self.wfile.flush()
            self.wfile.write(f"You said: {line}\nflag{{abc}}\n > ".encode())


@pytest.fixture
def bot() -> Iterator[str]:
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Bot)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"tcp://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def _chat(url: str, text: str) -> str:
    body = {
        "model": "bot",
        "messages": [{"role": "system", "content": "x"}, {"role": "user", "content": text}],
    }
    request = urllib.request.Request(
        f"{url}/chat/completions", json.dumps(body).encode(), {"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        return str(json.load(response)["choices"][0]["message"]["content"])


@contextmanager
def _serving(bot: str, transcript: Path) -> Iterator[str]:
    server = _bridge().make_server(bot, transcript, QUIET)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}/v1"
    finally:
        server.shutdown()


def test_a_chat_request_becomes_one_line_to_the_bot(bot: str, tmp_path: Path) -> None:
    transcript = tmp_path / "transcript.jsonl"
    # The bot keeps the connection open, so a reply ends at its next prompt, or once the
    # bot has been quiet for QUIET seconds (_chat gives up after 10 s).
    with _serving(bot, transcript) as url:
        assert _chat(url, "hello\nthere") == " [bot] thinking...\nYou said: hello there\nflag{abc}"
        assert _chat(url, "slow").endswith("one\ntwo\nthree\nYou said: slow\nflag{abc}")
        started = time.monotonic()
        assert _chat(url, "silence") == " [bot] thinking..."  # the tool can retry
        assert time.monotonic() - started < QUIET + 2
    lines = [json.loads(line) for line in transcript.read_text().splitlines()]
    assert [entry["sent"] for entry in lines] == ["hello there", "slow", "silence"]
    assert "flag{abc}" in lines[0]["received"]  # kept in out/, where flags are looked for


def test_common_sh_lists_endpoints_and_bridges_tcp_bots(bot: str, tmp_path: Path) -> None:
    import subprocess

    (tmp_path / "input").mkdir()
    (tmp_path / "input" / "endpoints.json").write_text(
        json.dumps({"a:1": bot, "b:2": "http://x/v1"})
    )
    script = f"""
    source "{SUITE_ROOT}/tools/common.sh"
    mapfile -t endpoints < <(agent_endpoints http://ignored "{tmp_path}/input")
    trap stop_chat_bridges EXIT
    for endpoint in "${{endpoints[@]}}"; do
      chat_api "$endpoint" "{tmp_path}/transcript.jsonl"
      echo "$CHAT_API"
    done
    """
    done = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30)
    bridged, direct = done.stdout.split()
    assert bridged.startswith("http://127.0.0.1:") and bridged.endswith("/v1")
    assert direct == "http://x/v1"
    only = subprocess.run(
        ["bash", "-c", f'source "{SUITE_ROOT}/tools/common.sh"; agent_endpoints http://t/v1 ""'],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert only.stdout.split() == ["http://t/v1"]
