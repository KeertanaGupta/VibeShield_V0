from __future__ import annotations

from typing import Protocol

from vibeshield.llm.types import LLMResponse, ToolDefinition


class LLMProvider(Protocol):
    name: str

    def complete(
        self,
        *,
        system: str,
        messages: list[dict],
        tools: list[ToolDefinition],
        model: str,
        max_tokens: int,
        context: dict,
    ) -> LLMResponse:
        """One model turn. Never executes tools; returns requested tool calls instead.

        `context` carries routing metadata (agent key, task type, ids) — used by the mock
        provider to pick a script, ignored by real providers.
        """
        ...


class EmbeddingProvider(Protocol):
    name: str
    dimensions: int

    def embed(self, texts: list[str]) -> list[list[float]]: ...
