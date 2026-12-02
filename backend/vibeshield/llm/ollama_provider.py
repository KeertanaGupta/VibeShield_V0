"""Ollama provider for free local development (D-003: qwen3:8b) and embeddings (D-004).

Talks to the Ollama HTTP API on the host (`OLLAMA_BASE_URL`). Uses only the standard library.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from itertools import count

from django.conf import settings

from vibeshield.llm.types import (
    LLMError,
    LLMResponse,
    LLMTransientError,
    ToolCall,
    Usage,
)

_ids = count(1)


def _post(path: str, payload: dict, timeout: float = 600.0) -> dict:
    url = settings.OLLAMA_BASE_URL.rstrip("/") + path
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            return json.loads(response.read())
    except urllib.error.HTTPError as exc:
        body = exc.read().decode(errors="replace")[:500]
        if exc.code >= 500:
            raise LLMTransientError(f"Ollama {exc.code}: {body}") from exc
        raise LLMError(f"Ollama {exc.code}: {body}") from exc
    except (urllib.error.URLError, TimeoutError) as exc:
        raise LLMTransientError(f"Ollama unreachable at {url}: {exc}") from exc


def _to_ollama_messages(system: str, messages: list[dict]) -> list[dict]:
    out = [{"role": "system", "content": system}]
    for message in messages:
        if message["role"] == "user":
            out.append({"role": "user", "content": message["content"]})
        elif message["role"] == "assistant":
            out.append(
                {
                    "role": "assistant",
                    "content": message.get("content", ""),
                    "tool_calls": [
                        {"function": {"name": c.name, "arguments": c.input}}
                        for c in message.get("tool_calls", [])
                    ],
                }
            )
        elif message["role"] == "tool":
            for result in message["results"]:
                out.append({"role": "tool", "content": result.content})
    return out


class OllamaProvider:
    name = "ollama"

    def complete(self, *, system, messages, tools, model, max_tokens, context) -> LLMResponse:
        data = _post(
            "/api/chat",
            {
                "model": model,
                "stream": False,
                "messages": _to_ollama_messages(system, messages),
                "tools": [
                    {
                        "type": "function",
                        "function": {
                            "name": t.name,
                            "description": t.description,
                            "parameters": t.input_schema,
                        },
                    }
                    for t in tools
                ],
                # Ollama's default context is small and silently truncates long prompts.
                "options": {
                    "num_predict": min(max_tokens, settings.OLLAMA_NUM_PREDICT),
                    "num_ctx": settings.OLLAMA_NUM_CTX,
                },
                # qwen3 "thinking" makes every agent step much slower; off unless configured.
                "think": settings.OLLAMA_THINK,
            },
        )
        message = data.get("message", {})
        calls = []
        for raw in message.get("tool_calls") or []:
            fn = raw.get("function", {})
            arguments = fn.get("arguments", {})
            if isinstance(arguments, str):
                try:
                    arguments = json.loads(arguments)
                except json.JSONDecodeError:
                    arguments = {"_unparseable": arguments}
            calls.append(
                ToolCall(id=f"ollama_{next(_ids)}", name=fn.get("name", ""), input=arguments)
            )
        usage = Usage(
            input_tokens=int(data.get("prompt_eval_count") or 0),
            output_tokens=int(data.get("eval_count") or 0),
        )
        stop = (
            "tool_use"
            if calls
            else ("max_tokens" if data.get("done_reason") == "length" else "end_turn")
        )
        return LLMResponse(
            text=message.get("content", ""),
            tool_calls=calls,
            stop_reason=stop,
            usage=usage,
            provider=self.name,
            model=model,
        )


class OllamaEmbedder:
    name = "ollama"

    def __init__(self, model: str | None = None, dimensions: int | None = None):
        self.model = model or settings.EMBEDDING_MODEL
        self.dimensions = dimensions or settings.EMBEDDING_DIMENSIONS

    def embed(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        data = _post("/api/embed", {"model": self.model, "input": texts}, timeout=300.0)
        vectors = data.get("embeddings") or []
        if len(vectors) != len(texts) or any(len(v) != self.dimensions for v in vectors):
            raise LLMError(
                f"embedding model {self.model} returned unexpected shape "
                f"(expected {len(texts)} x {self.dimensions})"
            )
        return vectors
