"""Mock LLM provider: deterministic, offline, free. Used by every automated test (D-003).

Responses come from *scripts* registered per agent key. A script is a callable
`script(system, messages, tools, context) -> LLMResponse` or a list of LLMResponses that are
returned in order (one per turn). Agents may also register a *default* script — a deterministic
heuristic — so the whole pipeline runs end-to-end with LLM_PROVIDER=mock and no API key.
"""

from __future__ import annotations

import itertools
from collections.abc import Callable, Sequence

from vibeshield.llm.types import LLMError, LLMResponse, ToolCall, ToolDefinition, Usage

Script = Callable[[str, list[dict], list[ToolDefinition], dict], LLMResponse]

_default_scripts: dict[str, Script] = {}
_test_scripts: dict[str, Script] = {}
_ids = itertools.count(1)


def respond(text: str = "", tool_calls: Sequence[tuple[str, dict]] = (), **kw) -> LLMResponse:
    """Build a mock response. `tool_calls` is a list of (tool_name, input) pairs."""
    calls = [ToolCall(id=f"mock_call_{next(_ids)}", name=n, input=i) for n, i in tool_calls]
    return LLMResponse(
        text=text,
        tool_calls=calls,
        stop_reason=kw.pop("stop_reason", "tool_use" if calls else "end_turn"),
        usage=kw.pop("usage", Usage(input_tokens=100, output_tokens=20)),
        provider="mock",
        model="mock",
        **kw,
    )


def _as_script(script: Script | Sequence[LLMResponse]) -> Script:
    if callable(script):
        return script
    turns = iter(list(script))

    def scripted(system, messages, tools, context):
        try:
            return next(turns)
        except StopIteration:
            raise LLMError("mock script ran out of responses") from None

    return scripted


def register_default_script(agent_key: str, script: Script) -> None:
    _default_scripts[agent_key] = script


def set_script(agent_key: str, script: Script | Sequence[LLMResponse]) -> None:
    """Test helper: override the script for one agent (clear with `clear_scripts`)."""
    _test_scripts[agent_key] = _as_script(script)


def clear_scripts() -> None:
    _test_scripts.clear()


class MockProvider:
    name = "mock"

    def complete(self, *, system, messages, tools, model, max_tokens, context) -> LLMResponse:
        agent = context.get("agent", "")
        script = _test_scripts.get(agent) or _default_scripts.get(agent)
        if script is None:
            raise LLMError(f"no mock script registered for agent {agent!r}")
        return script(system, messages, tools, context)
