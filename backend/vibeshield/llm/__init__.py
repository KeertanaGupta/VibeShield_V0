"""LLM Gateway (Feature 16): the single entry point from agents to any model provider.

    gateway = LLMGateway()
    response = gateway.complete(system=..., messages=..., tools=..., context={...}, scan=scan)

The gateway picks the provider from settings (mock | ollama | anthropic), enforces the per-scan
token budget (D-016), retries transient provider errors and records token usage on the Scan.
It never executes tools.
"""

from __future__ import annotations

import logging
import time

from django.conf import settings
from django.db.models import F

from vibeshield.llm.types import (
    LLMBudgetExceeded,
    LLMError,
    LLMResponse,
    LLMTransientError,
    ToolCall,
    ToolDefinition,
    ToolResultMessage,
    Usage,
)

logger = logging.getLogger(__name__)

DEFAULT_MODELS = {"mock": "mock", "ollama": "qwen3:8b", "anthropic": "claude-sonnet-5-5"}

__all__ = [
    "LLMBudgetExceeded",
    "LLMError",
    "LLMGateway",
    "LLMResponse",
    "LLMTransientError",
    "ToolCall",
    "ToolDefinition",
    "ToolResultMessage",
    "Usage",
    "get_embedder",
    "get_llm_provider",
]


def get_llm_provider(name: str | None = None):
    name = name or settings.LLM_PROVIDER
    if name == "mock":
        from vibeshield.llm.mock import MockProvider

        return MockProvider()
    if name == "ollama":
        from vibeshield.llm.ollama_provider import OllamaProvider

        return OllamaProvider()
    if name == "anthropic":
        from vibeshield.llm.anthropic_provider import AnthropicProvider

        return AnthropicProvider()
    raise LLMError(f"unknown LLM_PROVIDER: {name!r}")


def get_embedder(name: str | None = None):
    name = name or settings.EMBEDDING_PROVIDER
    if name == "fake":
        from vibeshield.llm.embeddings import FakeEmbedder

        return FakeEmbedder()
    if name == "ollama":
        from vibeshield.llm.ollama_provider import OllamaEmbedder

        return OllamaEmbedder()
    raise LLMError(f"unknown EMBEDDING_PROVIDER: {name!r}")


def scan_token_budget(scan) -> int:
    configured = (scan.project.scan_settings or {}).get("llm_token_budget")
    return int(configured or settings.LLM_DEFAULT_SCAN_TOKEN_BUDGET)


class LLMGateway:
    def __init__(self, provider=None, model: str | None = None):
        self.provider = provider or get_llm_provider()
        self.model = model or settings.LLM_MODEL or DEFAULT_MODELS.get(self.provider.name, "")

    def complete(
        self,
        *,
        system: str,
        messages: list[dict],
        tools: list[ToolDefinition],
        context: dict | None = None,
        scan=None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        if scan is not None:
            scan.refresh_from_db(fields=["llm_tokens_used"])
            budget = scan_token_budget(scan)
            if scan.llm_tokens_used >= budget:
                raise LLMBudgetExceeded(
                    f"scan S-{scan.pk} used {scan.llm_tokens_used} of {budget} LLM tokens"
                )

        attempts = settings.LLM_MAX_RETRIES + 1
        for attempt in range(1, attempts + 1):
            try:
                response = self.provider.complete(
                    system=system,
                    messages=messages,
                    tools=tools,
                    model=self.model,
                    max_tokens=max_tokens or settings.LLM_MAX_TOKENS,
                    context=context or {},
                )
                break
            except LLMTransientError:
                if attempt == attempts:
                    raise
                delay = settings.LLM_RETRY_BASE_SECONDS * (2 ** (attempt - 1))
                logger.warning(
                    "Transient LLM error, retry %s/%s in %.1fs", attempt, attempts, delay
                )
                time.sleep(delay)

        if scan is not None and response.usage.total:
            type(scan).objects.filter(pk=scan.pk).update(
                llm_tokens_used=F("llm_tokens_used") + response.usage.total
            )
        return response
