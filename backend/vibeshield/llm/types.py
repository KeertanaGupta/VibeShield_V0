"""Provider-neutral types for the LLM Gateway (Feature 16, architecture §9).

Conversation messages are plain dicts in one neutral shape; each provider translates them:
    {"role": "user", "content": "<text>"}
    {"role": "assistant", "content": "<text>", "tool_calls": [ToolCall, ...],
     "raw": <provider data>}
    {"role": "tool", "results": [ToolResultMessage, ...]}
`raw` lets a provider replay its own assistant turn exactly (e.g. Anthropic thinking blocks).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

StopReason = Literal["end_turn", "tool_use", "max_tokens", "refusal", "error"]


@dataclass(frozen=True)
class ToolDefinition:
    name: str
    description: str
    input_schema: dict


@dataclass(frozen=True)
class ToolCall:
    id: str
    name: str
    input: dict


@dataclass(frozen=True)
class ToolResultMessage:
    tool_call_id: str
    content: str
    is_error: bool = False


@dataclass(frozen=True)
class Usage:
    input_tokens: int = 0
    output_tokens: int = 0

    @property
    def total(self) -> int:
        return self.input_tokens + self.output_tokens


@dataclass
class LLMResponse:
    text: str
    tool_calls: list[ToolCall]
    stop_reason: StopReason
    usage: Usage
    provider: str
    model: str
    raw: Any = None  # provider-specific assistant content, replayed verbatim
    refusal_category: str | None = None
    extra: dict = field(default_factory=dict)

    def as_assistant_message(self) -> dict:
        return {
            "role": "assistant",
            "content": self.text,
            "tool_calls": list(self.tool_calls),
            "raw": self.raw,
            "provider": self.provider,
        }


class LLMError(Exception):
    """A provider call failed in a way retrying will not fix."""


class LLMTransientError(LLMError):
    """Rate limit, overload, timeout or connection problem — safe to retry."""


class LLMBudgetExceeded(LLMError):
    """The scan's LLM token budget (D-016) is used up."""
