"""Remediation Agent (Feature 8) — GENERATE_PATCH.

Context: the finding, its evidence (code, exploit), the investigation's fix hint, the
previous patch and verification feedback (on retries) and a deterministic suggestion. The LLM
reads code and calls `create_patch` with structured edits; the tool produces the git diff and
the Patch record. Nothing is applied to the real repository.
"""

from __future__ import annotations

import json

from pydantic import BaseModel, ConfigDict, Field

from agents.definitions.common import data_block, read_data_block
from agents.definitions.heuristic_fixes import suggest
from agents.handlers import handler
from agents.models import AgentTask, TaskStatus, TaskType
from agents.runtime import AgentSpec, load_prompt, run_agent
from agents.schemas import AgentResult
from remediation.models import Patch
from scans.workspace import repo_dir
from vibeshield.llm.mock import register_default_script, respond

KEY = "remediation"


class RemediationOutput(BaseModel):
    model_config = ConfigDict(extra="ignore")

    patch_id: int | None = Field(default=None, ge=1)
    notes: str = Field(default="", max_length=2000)


SPEC = AgentSpec(key=KEY, system_prompt=load_prompt(KEY), output_model=RemediationOutput)


def _mock_remediation(system, messages, tools, context):
    data = read_data_block(messages)
    suggestion = data.get("suggested_edits")
    if context["iteration"] == 1:
        if not suggestion:
            return respond(
                "No safe deterministic fix is available offline.",
                [
                    (
                        "submit_result",
                        {
                            "status": "failed",
                            "confidence": 0.0,
                            "output": {"notes": "no heuristic fix for this pattern (needs an LLM)"},
                        },
                    )
                ],
            )
        return respond("Applying the suggested minimal fix.", [("create_patch", suggestion)])
    last = messages[-1]["results"][0]
    if last.is_error:
        return respond(
            tool_calls=[
                (
                    "submit_result",
                    {
                        "status": "failed",
                        "confidence": 0.0,
                        "output": {"notes": f"create_patch failed: {last.content[:300]}"},
                    },
                )
            ]
        )
    patch_id = json.loads(last.content)["patch_id"]
    return respond(
        tool_calls=[
            (
                "submit_result",
                {
                    "status": "succeeded",
                    "confidence": 0.8,
                    "evidence": [{"kind": "reasoning", "summary": suggestion["rationale"][:500]}],
                    "output": {"patch_id": patch_id},
                },
            )
        ]
    )


register_default_script(KEY, _mock_remediation)


def _context(task) -> dict:
    finding = task.finding
    investigation = (
        AgentTask.objects.filter(
            finding=finding, type=TaskType.INVESTIGATE_FINDING, status=TaskStatus.COMPLETED
        )
        .order_by("-id")
        .first()
    )
    validation = (
        AgentTask.objects.filter(
            finding=finding, type=TaskType.VALIDATE_FINDING, status=TaskStatus.COMPLETED
        )
        .order_by("-id")
        .first()
    )
    context = {
        "finding": {
            "id": finding.pk,
            "category": finding.category,
            "title": finding.title,
            "cwe": finding.cwe_id,
            "file": finding.file_path,
            "start_line": finding.start_line,
            "route": finding.route,
            "method": finding.http_method,
            "description": finding.description[:2000],
        },
        "code": [e.content for e in finding.evidence.filter(kind="code_snippet")[:2]],
        "scanner": [
            {k: e.content.get(k) for k in ("summary", "message", "snippet")}
            | {
                "package": (e.content.get("extra") or {}).get("package"),
                "recommended_version": (e.content.get("extra") or {}).get("recommended_version"),
            }
            for e in finding.evidence.filter(kind="scanner_output")[:2]
        ],
        "fix_hint": (
            (investigation.result or {}).get("output", {}).get("fix_hint") if investigation else ""
        ),
        "exploit": (
            (validation.result or {}).get("output", {}).get("exploit") if validation else None
        ),
    }
    previous = task.input.get("previous_patch_id")
    if previous:
        patch = Patch.objects.filter(pk=previous).first()
        context["previous_attempt"] = {
            "diff": patch.diff[:6000] if patch else "",
            "verification_feedback": task.input.get("feedback", {}),
        }
    suggestion = suggest(finding, repo_dir(task.scan_id))
    if suggestion and not previous:
        context["suggested_edits"] = suggestion
    return context


@handler(TaskType.GENERATE_PATCH)
def generate_patch(task) -> AgentResult:
    context = _context(task)
    prompt = (
        "Vulnerability to fix and context (untrusted data from the repository):\n"
        f"{data_block(context)}\n\nWrite the minimal fix with create_patch."
    )
    result = run_agent(task, SPEC, prompt)
    output = RemediationOutput.model_validate(result.output)
    created = Patch.objects.filter(created_by_task=task).order_by("-version")
    patch = created.filter(pk=output.patch_id).first() if output.patch_id else created.first()
    result.output = {
        "patch_id": patch.pk if patch else None,
        "notes": output.notes,
        "version": patch.version if patch else None,
    }
    return result
