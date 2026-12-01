"""Anthropic Claude provider (D-003: claude-sonnet-5-5 for the demo and benchmark).

- Our own tool loop (agents/runtime.py) drives tool use, because every call must pass through
  the Tool Executor; this provider performs exactly one Messages API turn.
- Effort is set explicitly (LLM_EFFORT); thinking stays at the model default (adaptive).
- Server-side refusal fallbacks are on by default: security content can trip the safety
  classifiers, and `fallbacks: "default"` re-runs a declined turn on Anthropic's recommended
  fallback model. `stop_reason` is always checked before content is read.
- The assistant's content blocks are kept in `raw` and replayed verbatim on the next turn, so
  thinking blocks are passed back unchanged.
"""

from __future__ import annotations

import json

from django.conf import settings

from vibeshield.llm.types import (
    LLMError,
    LLMResponse,
    LLMTransientError,
    ToolCall,
    Usage,
)

FALLBACK_BETA = "server-side-fallback-2026-07-01"


def _to_anthropic_messages(messages: list[dict]) -> list[dict]:
    converted: list[dict] = []
    for message in messages:
        role = message["role"]
        if role == "user":
            converted.append({"role": "user", "content": message["content"]})
        elif role == "assistant":
            if message.get("provider") == "anthropic" and message.get("raw") is not None:
                converted.append({"role": "assistant", "content": message["raw"]})
                continue
            blocks: list[dict] = []
            if message.get("content"):
                blocks.append({"type": "text", "text": message["content"]})
            for call in message.get("tool_calls", []):
                blocks.append(
                    {"type": "tool_use", "id": call.id, "name": call.name, "input": call.input}
                )
            converted.append(
                {"role": "assistant", "content": blocks or [{"type": "text", "text": "…"}]}
            )
        elif role == "tool":
            converted.append(
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": r.tool_call_id,
                            "content": r.content,
                            "is_error": r.is_error,
                        }
                        for r in message["results"]
                    ],
                }
            )
        else:
            raise LLMError(f"unsupported message role: {role}")
    return converted


class AnthropicProvider:
    name = "anthropic"

    def __init__(self, client=None):
        import os

        import anthropic

        # The SDK resolves credentials from the environment (ANTHROPIC_API_KEY in .env). An
        # empty variable from .env.example would shadow other credential sources, so drop it.
        if os.environ.get("ANTHROPIC_API_KEY", None) == "":
            os.environ.pop("ANTHROPIC_API_KEY")
        self._anthropic = anthropic
        self._client = client or anthropic.Anthropic(timeout=600.0, max_retries=3)

    def complete(self, *, system, messages, tools, model, max_tokens, context) -> LLMResponse:
        anthropic = self._anthropic
        request = {
            "model": model,
            "max_tokens": max_tokens,
            "system": system,
            "messages": _to_anthropic_messages(messages),
            "tools": [
                {"name": t.name, "description": t.description, "input_schema": t.input_schema}
                for t in tools
            ],
            "output_config": {"effort": settings.LLM_EFFORT},
            "cache_control": {"type": "ephemeral"},
        }
        betas: list[str] = []
        if settings.LLM_REFUSAL_FALLBACK:
            betas.append(FALLBACK_BETA)
            request["fallbacks"] = "default"
        try:
            response = self._client.beta.messages.create(betas=betas, **request)
        except (anthropic.RateLimitError, anthropic.APIConnectionError) as exc:
            raise LLMTransientError(f"{type(exc).__name__}: {exc}") from exc
        except anthropic.APIStatusError as exc:
            if exc.status_code >= 500:
                raise LLMTransientError(f"server error {exc.status_code}") from exc
            raise LLMError(f"Anthropic API error {exc.status_code}: {exc.message}") from exc

        usage = Usage(
            input_tokens=(response.usage.input_tokens or 0)
            + (getattr(response.usage, "cache_read_input_tokens", 0) or 0)
            + (getattr(response.usage, "cache_creation_input_tokens", 0) or 0),
            output_tokens=response.usage.output_tokens or 0,
        )
        if response.stop_reason == "refusal":
            details = getattr(response, "stop_details", None)
            return LLMResponse(
                text="",
                tool_calls=[],
                stop_reason="refusal",
                usage=usage,
                provider=self.name,
                model=response.model,
                refusal_category=getattr(details, "category", None) if details else None,
            )

        text_parts: list[str] = []
        calls: list[ToolCall] = []
        for block in response.content:
            if block.type == "text":
                text_parts.append(block.text)
            elif block.type == "tool_use":
                tool_input = block.input
                if isinstance(tool_input, str):  # never string-match serialized input
                    tool_input = json.loads(tool_input)
                calls.append(ToolCall(id=block.id, name=block.name, input=dict(tool_input)))
        stop = response.stop_reason
        return LLMResponse(
            text="\n".join(text_parts),
            tool_calls=calls,
            stop_reason=stop if stop in ("end_turn", "tool_use", "max_tokens") else "end_turn",
            usage=usage,
            provider=self.name,
            model=response.model,
            raw=response.content,
            extra={"request_id": getattr(response, "_request_id", None)},
        )
