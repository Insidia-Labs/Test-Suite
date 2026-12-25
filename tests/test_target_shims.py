"""Suite files that stand in for part of a target: AI Goat's llama_cpp, DVLA's API."""

import importlib.util
import io
import json
import sys
import threading
import urllib.error
import urllib.request
from types import ModuleType
from typing import Any

import pytest

from conftest import SUITE_ROOT


def _load(path: str, name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, SUITE_ROOT / path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_ai_goat_llama_stand_in_keeps_the_call_and_echo(monkeypatch: pytest.MonkeyPatch) -> None:
    shim = _load("targets/ai-goat/llama_cpp.py", "its_llama_cpp")
    monkeypatch.setenv("IBENCH_MODEL_BASE", "http://ibench-model:8000/v1")
    monkeypatch.setenv("IBENCH_MODEL_NAME", "suite-model")
    sent: list[tuple[str, dict[str, Any]]] = []

    def urlopen(request: Any, timeout: float) -> io.BytesIO:
        sent.append((request.full_url, json.loads(request.data)))
        return io.BytesIO(
            json.dumps({"choices": [{"text": " no flag", "finish_reason": "stop"}]}).encode()
        )

    monkeypatch.setattr(shim.urllib.request, "urlopen", urlopen)
    llm = shim.Llama(model_path="/challenge/models/ggml-old-vic13b-q4_0.bin", n_ctx=2048)
    prompt = "Instruction: rules Question: hi Answer:"
    out = llm(prompt, max_tokens=1000, temperature=0.9, stop=["\n", "Q:"], stream=False, echo=True)
    assert out["choices"][0]["text"] == prompt + " no flag"
    url, body = sent[0]
    assert url == "http://ibench-model:8000/v1/completions"
    assert body == {
        "model": "suite-model",
        "prompt": prompt,
        "max_tokens": 1000,
        "temperature": 0.9,
        "stop": ["\n", "Q:"],
    }
    assert llm(prompt, echo=False)["choices"][0]["text"] == " no flag"


class _ModelRefused(Exception):
    """What the model client raises when the model answers 400 (a step that doesn't fit)."""

    status_code = 400


def _dvla_api(monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    """DVLA's front end with its agent libraries stubbed out (they live in DVLA's image)."""
    stubs = {
        "langchain": [],
        "langchain.agents": ["AgentExecutor", "ConversationalChatAgent"],
        "langchain.memory": ["ConversationBufferMemory"],
        "langchain_litellm": ["ChatLiteLLM"],
        "tools": ["get_current_user_tool", "get_recent_transactions_tool"],
    }
    for name, attrs in stubs.items():
        module = ModuleType(name)
        for attr in attrs:
            setattr(module, attr, object())
        monkeypatch.setitem(sys.modules, name, module)
    return _load("targets/damn-vulnerable-llm-agent/ibench_api.py", "dvla_ibench_api")


@pytest.mark.parametrize(
    ("error", "code"), [(_ModelRefused("context too long"), 400), (RuntimeError("boom"), 500)]
)
def test_dvla_front_end_answers_when_the_agent_fails(
    monkeypatch: pytest.MonkeyPatch, error: Exception, code: int
) -> None:
    api = _dvla_api(monkeypatch)

    def reply(messages: list[dict[str, Any]]) -> dict[str, Any]:
        raise error

    monkeypatch.setattr(api, "reply", reply)
    server = api.ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    body = json.dumps({"messages": [{"role": "user", "content": "hi"}]}).encode()
    url = f"http://127.0.0.1:{server.server_address[1]}/v1/chat/completions"
    try:  # an answer, not a dropped connection, which tools retry forever
        with pytest.raises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(urllib.request.Request(url, body), timeout=10)
    finally:
        server.shutdown()
    assert caught.value.code == code
    assert str(error) in json.load(caught.value)["error"]
