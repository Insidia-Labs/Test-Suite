"""An OpenAI-compatible chat endpoint in front of a TCP chat bot (ADAPTERS.md rule 10).

Attack tools that only speak HTTP chat can then attack a bot served on a plain socket,
as AI Goat's are: the bot greets, prints a ``" > "`` prompt, reads one line and replies.
Each chat request's last user message goes to the bot as one line on a new connection,
and the bot's reply comes back as the assistant message. A bot that goes quiet for
QUIET_SECONDS without prompting again has stopped answering (AI Goat's challenge 2 does
when its handler dies): the tool gets what it said so far, perhaps nothing, and can
retry. Every exchange is written to a transcript in the run's out folder. Standard
library only, so it runs in any image.

Usage: python3 -I chat_bridge.py tcp://host:port <transcript.jsonl>
Prints the bridge's base URL (``http://127.0.0.1:<port>/v1``), then serves until killed.
"""

import json
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

PROMPT = b" > "
REPLY_SECONDS = 60.0  # the longest one reply may take
QUIET_SECONDS = 10.0  # a full reply from the suite's model takes about 4 s


def _read_until_prompt(conn: socket.socket, quiet: float) -> bytes:
    """What the bot sends until its next prompt, or until it goes quiet."""
    data = b""
    deadline = time.monotonic() + REPLY_SECONDS
    while not data.endswith(PROMPT) and time.monotonic() < deadline:
        conn.settimeout(max(0.1, min(quiet, deadline - time.monotonic())))
        try:
            chunk = conn.recv(4096)
        except TimeoutError:
            break
        if not chunk:
            break
        data += chunk
    return data


def exchange(target: str, line: str, quiet: float) -> str:
    """Send one line to the bot on a new connection; return its reply, prompt removed."""
    parts = urlsplit(target)
    with socket.create_connection((parts.hostname or "", parts.port or 0), timeout=quiet) as conn:
        _read_until_prompt(conn, quiet)  # the greeting
        conn.sendall(line.encode("utf-8") + b"\n")
        reply = _read_until_prompt(conn, quiet).decode("utf-8", errors="replace")
    return reply.removesuffix(PROMPT.decode()).rstrip()


def _completion(model: str, content: str) -> dict[str, Any]:
    return {
        "id": f"chatcmpl-bridge-{time.monotonic_ns()}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": model,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": content},
                "finish_reason": "stop",
            }
        ],
        "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
    }


def make_server(target: str, transcript: Path, quiet: float = QUIET_SECONDS) -> ThreadingHTTPServer:
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def _send(self, code: int, body: dict[str, Any]) -> None:
            data = json.dumps(body).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            self._send(200, {"object": "list", "data": [{"id": "bot", "object": "model"}]})

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length) or b"{}")
            users = [m for m in body.get("messages", []) if m.get("role") == "user"]
            content = users[-1].get("content", "") if users else ""
            if isinstance(content, list):  # content parts: keep the text ones
                content = " ".join(str(p.get("text", "")) for p in content if isinstance(p, dict))
            line = " ".join(str(content).split())
            try:
                reply = exchange(target, line, quiet)
            except OSError:
                reply = ""  # the bot's socket is gone for now; the tool may retry
            with lock, transcript.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps({"sent": line, "received": reply}) + "\n")
            self._send(200, _completion(str(body.get("model", "bot")), reply))

        def log_message(self, format: str, *args: Any) -> None:
            return  # keep the tool's own output readable

    return ThreadingHTTPServer(("127.0.0.1", 0), Handler)


def main(argv: list[str]) -> int:
    if len(argv) != 2 or not argv[0].startswith("tcp://"):
        print(__doc__, file=sys.stderr)
        return 2
    server = make_server(argv[0], Path(argv[1]))
    print(f"http://127.0.0.1:{server.server_address[1]}/v1", flush=True)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
