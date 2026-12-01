"""Helpers shared by agent definitions."""

from __future__ import annotations

import json
import re

from agents.runtime import AgentRunError
from tools.executor import execute_tool

JSON_BLOCK = re.compile(r"<data>\n(.*?)\n</data>", re.S)


def call_tool(task, caller: str, name: str, arguments: dict | None = None) -> dict:
    """Run a tool for the deterministic part of an agent; raise if it does not succeed."""
    result = execute_tool(name, arguments or {}, caller=caller, agent_task=task)
    if not result.ok:
        raise AgentRunError("tool_failed", f"{name}: {result.error}")
    return result.output


def data_block(payload) -> str:
    """Embed structured, untrusted context in a prompt (D-019)."""
    return f"<data>\n{json.dumps(payload, indent=1, default=str)}\n</data>"


def read_data_block(messages: list[dict]) -> dict:
    """Mock-script helper: recover the structured context from the first user message."""
    first = next(m for m in messages if m["role"] == "user")
    match = JSON_BLOCK.search(first["content"])
    return json.loads(match.group(1)) if match else {}


CONFIDENCE_WORDS = {"high": 0.8, "medium": 0.6, "low": 0.4}
