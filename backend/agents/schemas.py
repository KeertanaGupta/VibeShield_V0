"""Structured task envelope and agent result (design doc §6, architecture §4).

Agents never exchange free-form messages: the Orchestrator hands an agent a TaskEnvelope and
the agent returns an AgentResult. Both are validated here; an invalid result is a failed attempt.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class Constraints(BaseModel):
    model_config = ConfigDict(extra="allow")

    sandbox_only: bool = False
    max_attempts: int = Field(default=3, ge=1, le=10)
    timeout_seconds: int = Field(default=600, ge=10, le=3600)


class TaskEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    task_id: str
    scan_id: str
    type: str
    finding_id: str | None = None
    agent: str | None
    input: dict[str, Any] = Field(default_factory=dict)
    constraints: Constraints = Field(default_factory=Constraints)

    @classmethod
    def from_task(cls, task) -> TaskEnvelope:
        return cls(
            task_id=f"T-{task.pk}",
            scan_id=f"S-{task.scan_id}",
            type=task.type,
            finding_id=f"F-{task.finding_id}" if task.finding_id else None,
            agent=f"{task.agent.key}_agent" if task.agent_id else None,
            input=task.input or {},
            constraints=Constraints(
                max_attempts=task.max_attempts,
                timeout_seconds=task.timeout_seconds,
                **{
                    k: v
                    for k, v in (task.constraints or {}).items()
                    if k not in {"max_attempts", "timeout_seconds"}
                },
            ),
        )


class EvidenceItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal[
        "code_snippet", "scanner_output", "http_exchange", "sandbox_log", "test_output", "reasoning"
    ]
    supports: Literal["for", "against", "neutral"] = "neutral"
    summary: str = Field(max_length=2000)
    content: dict[str, Any] = Field(default_factory=dict)
    tool_execution_id: int | None = None


class NextAction(BaseModel):
    model_config = ConfigDict(extra="forbid")

    recommendation: str = Field(max_length=60)
    reason: str = Field(default="", max_length=2000)


class AgentResult(BaseModel):
    """What every agent run returns. `next_action` is only a recommendation (design rule 2)."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["succeeded", "failed", "inconclusive"]
    evidence: list[EvidenceItem] = Field(default_factory=list, max_length=50)
    tool_calls: list[int] = Field(default_factory=list)  # ToolExecution ids, filled by runtime
    confidence: float = Field(ge=0.0, le=1.0)
    next_action: NextAction | None = None
    output: dict[str, Any] = Field(default_factory=dict)
