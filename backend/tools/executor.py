"""The Tool Executor: the only path from an agent to a tool (design rule 3, Feature 12).

Pipeline for every call (architecture §7.1):
  1. tool exists and is enabled           → else DENIED
  2. caller is whitelisted for the tool   → else DENIED
  3. arguments validate against schema    → else DENIED
  4. tool guards (paths, targets, sizes)  → else DENIED
  5. approval-gated tool has an Approval  → else DENIED
  6. run, then record status/output/duration/error
Every call — including denied ones — leaves one ToolExecution row (Feature 14 audit trail).
The context (workspace, scan, finding) is derived from the AgentTask, never from LLM input.
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
from dataclasses import dataclass
from typing import Any

from django.conf import settings
from django.utils import timezone
from pydantic import ValidationError

from tools.models import Tool, ToolExecution, ToolExecutionStatus
from tools.permissions import is_allowed
from tools.registry import ToolContext, ToolDenied, ToolError, ToolSpec, get_spec

logger = logging.getLogger(__name__)


class ToolTimeout(ToolError):
    """Raised by a tool when it hit its own time limit."""


@dataclass(frozen=True)
class ToolResult:
    status: str
    execution_id: int
    output: dict | None = None
    error: dict | None = None

    @property
    def ok(self) -> bool:
        return self.status == ToolExecutionStatus.SUCCEEDED


def _serialize(output: Any) -> tuple[Any, str]:
    """Return (value to store, sha256 of the full JSON). Large outputs are truncated."""
    text = json.dumps(output, sort_keys=True, default=str)
    digest = hashlib.sha256(text.encode()).hexdigest()
    limit = settings.TOOL_OUTPUT_MAX_BYTES
    if len(text.encode()) <= limit:
        return output, digest
    return {
        "truncated": True,
        "original_bytes": len(text.encode()),
        "preview": text[:limit],
    }, digest


def _safe_arguments(arguments: Any) -> dict:
    """Arguments are stored as-is when they are a JSON object, otherwise wrapped."""
    if isinstance(arguments, dict):
        try:
            json.dumps(arguments)
            return arguments
        except (TypeError, ValueError):
            return {"unserializable": repr(arguments)[:2000]}
    return {"non_object_arguments": repr(arguments)[:2000]}


def build_context(caller: str, agent_task=None, **overrides) -> ToolContext:
    """Derive what the call may touch from the AgentTask (trusted state), not the LLM."""
    from scans.workspace import repo_dir

    values: dict[str, Any] = {"caller": caller}
    if agent_task is not None:
        values.update(
            scan_id=agent_task.scan_id,
            finding_id=agent_task.finding_id,
            agent_task_id=agent_task.pk,
            workspace=repo_dir(agent_task.scan_id),
        )
    values.update(overrides)
    return ToolContext(**values)


def _check_approval(spec: ToolSpec, ctx: ToolContext, args: Any) -> None:
    from remediation.models import Approval, ApprovalDecision

    if ctx.finding_id is None:
        raise ToolDenied(f"{spec.name} requires an approved finding")
    approvals = Approval.objects.filter(
        finding_id=ctx.finding_id, decision=ApprovalDecision.APPROVED
    )
    patch_id = getattr(args, "patch_id", None)
    if patch_id is not None:
        approvals = approvals.filter(patch_id=patch_id)
    if not approvals.exists():
        raise ToolDenied(f"{spec.name} requires an Approval record (design rule 6)")


def execute_tool(
    tool_name: str,
    arguments: Any,
    *,
    caller: str,
    agent_task=None,
    agent_run=None,
    context: ToolContext | None = None,
) -> ToolResult:
    """Validate, authorize, run and audit one tool call."""
    execution = ToolExecution.objects.create(
        tool=Tool.objects.filter(name=tool_name).first(),
        tool_name=str(tool_name)[:100],
        agent_task=agent_task,
        agent_run=agent_run,
        caller=caller,
        arguments=_safe_arguments(arguments),
        status=ToolExecutionStatus.RUNNING,
        started_at=timezone.now(),
    )

    def finish(status: str, *, output=None, error=None, denial_reason="", started=None):
        execution.status = status
        execution.denial_reason = denial_reason[:500]
        execution.error = error
        execution.finished_at = timezone.now()
        if started is not None:
            execution.duration_ms = int((time.monotonic() - started) * 1000)
        if output is not None:
            execution.output, execution.output_sha256 = _serialize(output)
        execution.save()
        if status == ToolExecutionStatus.DENIED:
            logger.warning("Denied tool call %s by %s: %s", tool_name, caller, denial_reason)
        return ToolResult(status=status, execution_id=execution.pk, output=output, error=error)

    def deny(reason: str) -> ToolResult:
        return finish(
            ToolExecutionStatus.DENIED,
            denial_reason=reason,
            error={"code": "denied", "message": reason},
        )

    # 1. exists and enabled
    spec = get_spec(tool_name) if isinstance(tool_name, str) else None
    if spec is None:
        return deny(f"unknown tool: {tool_name!r}")
    if not spec.implemented or (execution.tool is not None and not execution.tool.enabled):
        return deny(f"tool {tool_name} is not enabled")

    # 2. whitelist
    if not is_allowed(caller, tool_name):
        return deny(f"{caller} is not allowed to use {tool_name}")

    # 3. schema
    if not isinstance(arguments, dict):
        return deny("arguments must be a JSON object")
    try:
        args = spec.args_model.model_validate(arguments)
    except ValidationError as exc:
        details = "; ".join(
            f"{'.'.join(str(p) for p in e['loc']) or 'arguments'}: {e['msg']}" for e in exc.errors()
        )
        return deny(f"invalid arguments: {details}")

    ctx = context or build_context(caller, agent_task)
    if spec.needs_workspace and (ctx.workspace is None or not ctx.workspace.is_dir()):
        return deny("the scan workspace is not available")

    # 4 + 5. guards and approval
    try:
        for guard in spec.guards:
            guard(ctx, args)
        if spec.requires_approval:
            _check_approval(spec, ctx, args)
    except ToolDenied as exc:
        return deny(str(exc))

    # 6. run
    started = time.monotonic()
    try:
        output = spec.func(ctx, args)  # type: ignore[misc]
    except ToolDenied as exc:
        return deny(str(exc))
    except ToolTimeout as exc:
        return finish(
            ToolExecutionStatus.TIMED_OUT,
            error={"code": "timeout", "message": str(exc)},
            started=started,
        )
    except ToolError as exc:
        return finish(
            ToolExecutionStatus.FAILED,
            error={"code": "tool_error", "message": str(exc)},
            started=started,
        )
    except Exception as exc:  # unexpected bug in a tool: record, never crash the agent loop
        logger.exception("Tool %s crashed", tool_name)
        return finish(
            ToolExecutionStatus.FAILED,
            error={"code": "internal_error", "message": f"{type(exc).__name__}: {exc}"[:1000]},
            started=started,
        )
    return finish(ToolExecutionStatus.SUCCEEDED, output=output, started=started)
