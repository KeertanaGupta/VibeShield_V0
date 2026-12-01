"""LLM Gateway (Feature 16). No test here touches the network."""

import math
from types import SimpleNamespace

import pytest

from vibeshield import llm
from vibeshield.llm import (
    LLMBudgetExceeded,
    LLMError,
    LLMGateway,
    LLMTransientError,
    ToolCall,
    ToolDefinition,
    ToolResultMessage,
    anthropic_provider,
    ollama_provider,
)
from vibeshield.llm.embeddings import FakeEmbedder
from vibeshield.llm.mock import MockProvider, clear_scripts, respond, set_script


@pytest.fixture(autouse=True)
def _clean_scripts():
    yield
    clear_scripts()


def test_provider_selection():
    assert llm.get_llm_provider("mock").name == "mock"
    assert llm.get_llm_provider("ollama").name == "ollama"
    with pytest.raises(LLMError):
        llm.get_llm_provider("gpt-whatever")
    assert llm.get_embedder("fake").name == "fake"
    with pytest.raises(LLMError):
        llm.get_embedder("nope")


def test_default_model_per_provider(settings):
    settings.LLM_MODEL = ""
    assert LLMGateway(provider=MockProvider()).model == "mock"
    assert LLMGateway(provider=SimpleNamespace(name="anthropic")).model == "claude-sonnet-5-5"
    assert LLMGateway(provider=SimpleNamespace(name="ollama")).model == "qwen3:8b"
    settings.LLM_MODEL = "claude-haiku-5-5"
    assert LLMGateway(provider=SimpleNamespace(name="anthropic")).model == "claude-haiku-5-5"


def test_mock_without_script_fails_loudly():
    with pytest.raises(LLMError):
        LLMGateway().complete(system="s", messages=[], tools=[], context={"agent": "nobody"})


@pytest.mark.django_db
def test_gateway_records_tokens_on_scan(scan):
    set_script("mapper", [respond("hi")])
    LLMGateway().complete(system="s", messages=[], tools=[], context={"agent": "mapper"}, scan=scan)
    scan.refresh_from_db()
    assert scan.llm_tokens_used == 120


@pytest.mark.django_db
def test_gateway_enforces_scan_budget(scan):
    scan.project.scan_settings = {"llm_token_budget": 100}
    scan.project.save()
    scan.llm_tokens_used = 100
    scan.save()
    with pytest.raises(LLMBudgetExceeded):
        LLMGateway().complete(
            system="s", messages=[], tools=[], context={"agent": "mapper"}, scan=scan
        )


def test_gateway_retries_transient_errors(settings):
    settings.LLM_RETRY_BASE_SECONDS = 0
    calls = []

    class Flaky:
        name = "mock"

        def complete(self, **kwargs):
            calls.append(1)
            if len(calls) < 3:
                raise LLMTransientError("overloaded")
            return respond("ok")

    assert LLMGateway(provider=Flaky()).complete(system="s", messages=[], tools=[]).text == "ok"
    assert len(calls) == 3


def test_gateway_gives_up_after_max_retries(settings):
    settings.LLM_RETRY_BASE_SECONDS = 0

    class Down:
        name = "mock"

        def complete(self, **kwargs):
            raise LLMTransientError("down")

    with pytest.raises(LLMTransientError):
        LLMGateway(provider=Down()).complete(system="s", messages=[], tools=[])


# --- Anthropic provider (fake client, no network) ---------------------------------------------


class FakeAnthropicClient:
    def __init__(self, response):
        self.requests = []
        self._response = response
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=self._create))

    def _create(self, **kwargs):
        self.requests.append(kwargs)
        return self._response


def _anthropic_response(content, stop_reason="end_turn", stop_details=None):
    return SimpleNamespace(
        content=content,
        stop_reason=stop_reason,
        stop_details=stop_details,
        model="claude-sonnet-5-5",
        usage=SimpleNamespace(
            input_tokens=50,
            output_tokens=10,
            cache_read_input_tokens=5,
            cache_creation_input_tokens=0,
        ),
    )


def test_anthropic_request_shape_and_tool_calls(settings):
    settings.LLM_EFFORT = "high"
    content = [
        SimpleNamespace(type="thinking", thinking=""),
        SimpleNamespace(type="text", text="Reading the route."),
        SimpleNamespace(type="tool_use", id="tu_1", name="read_file", input={"path": "a.js"}),
    ]
    client = FakeAnthropicClient(_anthropic_response(content, "tool_use"))
    provider = anthropic_provider.AnthropicProvider(client=client)
    tool = ToolDefinition("read_file", "Read a file", {"type": "object"})
    result = provider.complete(
        system="sys",
        messages=[{"role": "user", "content": "go"}],
        tools=[tool],
        model="claude-sonnet-5-5",
        max_tokens=1000,
        context={},
    )
    request = client.requests[0]
    assert request["model"] == "claude-sonnet-5-5"
    assert request["output_config"] == {"effort": "high"}
    assert request["fallbacks"] == "default"
    assert request["betas"] == [anthropic_provider.FALLBACK_BETA]
    assert "thinking" not in request and "temperature" not in request
    assert request["tools"][0]["name"] == "read_file"
    assert result.stop_reason == "tool_use"
    assert result.tool_calls == [ToolCall("tu_1", "read_file", {"path": "a.js"})]
    assert result.text == "Reading the route."
    assert result.usage.input_tokens == 55
    assert result.raw is content  # replayed verbatim, thinking blocks included


def test_anthropic_refusal_is_reported_not_read(settings):
    response = _anthropic_response(
        [], "refusal", stop_details=SimpleNamespace(category="cyber", explanation=None)
    )
    provider = anthropic_provider.AnthropicProvider(client=FakeAnthropicClient(response))
    result = provider.complete(
        system="s",
        messages=[{"role": "user", "content": "x"}],
        tools=[],
        model="m",
        max_tokens=10,
        context={},
    )
    assert result.stop_reason == "refusal"
    assert result.refusal_category == "cyber"
    assert result.tool_calls == []


def test_anthropic_fallback_can_be_disabled(settings):
    settings.LLM_REFUSAL_FALLBACK = False
    client = FakeAnthropicClient(_anthropic_response([SimpleNamespace(type="text", text="x")]))
    anthropic_provider.AnthropicProvider(client=client).complete(
        system="s",
        messages=[{"role": "user", "content": "x"}],
        tools=[],
        model="m",
        max_tokens=10,
        context={},
    )
    assert "fallbacks" not in client.requests[0] and client.requests[0]["betas"] == []


def test_anthropic_message_translation():
    raw = [{"type": "text", "text": "prior"}]
    messages = [
        {"role": "user", "content": "start"},
        {
            "role": "assistant",
            "content": "x",
            "tool_calls": [],
            "raw": raw,
            "provider": "anthropic",
        },
        {
            "role": "assistant",
            "content": "",
            "provider": "mock",
            "raw": None,
            "tool_calls": [ToolCall("c1", "read_file", {"path": "a"})],
        },
        {"role": "tool", "results": [ToolResultMessage("c1", "{}", True)]},
    ]
    out = anthropic_provider._to_anthropic_messages(messages)
    assert out[1] == {"role": "assistant", "content": raw}
    assert out[2]["content"][0]["type"] == "tool_use"
    assert out[3] == {
        "role": "user",
        "content": [
            {"type": "tool_result", "tool_use_id": "c1", "content": "{}", "is_error": True}
        ],
    }


# --- Ollama provider (patched HTTP) -----------------------------------------------------------


def test_ollama_tool_call_parsing(monkeypatch):
    def fake_post(path, payload, timeout=600.0):
        assert path == "/api/chat"
        assert payload["messages"][0] == {"role": "system", "content": "sys"}
        return {
            "message": {
                "content": "",
                "tool_calls": [{"function": {"name": "read_file", "arguments": '{"path": "a"}'}}],
            },
            "prompt_eval_count": 12,
            "eval_count": 3,
        }

    monkeypatch.setattr(ollama_provider, "_post", fake_post)
    result = ollama_provider.OllamaProvider().complete(
        system="sys",
        messages=[{"role": "user", "content": "hi"}],
        tools=[],
        model="qwen3:8b",
        max_tokens=100,
        context={},
    )
    assert result.stop_reason == "tool_use"
    assert result.tool_calls[0].input == {"path": "a"}
    assert result.usage.total == 15


def test_ollama_embedder_checks_shape(monkeypatch, settings):
    monkeypatch.setattr(
        ollama_provider, "_post", lambda path, payload, timeout=0: {"embeddings": [[0.1] * 3]}
    )
    with pytest.raises(LLMError):
        ollama_provider.OllamaEmbedder(dimensions=768).embed(["x"])
    assert ollama_provider.OllamaEmbedder(dimensions=3).embed(["x"]) == [[0.1] * 3]


# --- Fake embedder ----------------------------------------------------------------------------


def _cos(a, b):
    return sum(x * y for x, y in zip(a, b, strict=True))


def test_fake_embedder_is_deterministic_normalized_and_meaningful():
    embedder = FakeEmbedder()
    a, a2, related, unrelated = embedder.embed(
        [
            "router.get('/api/orders/:id') findById(req.params.id)",
            "router.get('/api/orders/:id') findById(req.params.id)",
            "const order = await Orders.findById(id)",
            "body { color: red; font-size: 12px }",
        ]
    )
    assert a == a2 and len(a) == 768
    assert math.isclose(math.sqrt(sum(v * v for v in a)), 1.0, rel_tol=1e-9)
    assert _cos(a, related) > _cos(a, unrelated)
