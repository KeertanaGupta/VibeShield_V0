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
from agents.runtime import AgentRunError, AgentSpec, load_prompt, run_agent
from agents.schemas import AgentResult, EvidenceItem
from findings.dependencies import dependency_entries
from remediation.models import Patch
from scans.workspace import repo_dir
from tools.executor import execute_tool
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
                "packages": [
                    {
                        "package": p.get("package"),
                        "recommended_version": p.get("recommended_version"),
                    }
                    for p in dependency_entries(e.content.get("extra"))
                ][:40],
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


def _deterministic_fallback(task, context: dict, exc: AgentRunError):
    """If the model fails, apply the deterministic suggestion through the same audited tool."""
    suggestion = context.get("suggested_edits")
    notes = f"LLM remediation failed ({exc.code})"
    if suggestion:
        created = execute_tool("create_patch", suggestion, caller=KEY, agent_task=task)
        if created.ok:
            notes += "; deterministic suggested edits applied"
            output = RemediationOutput(patch_id=created.output["patch_id"], notes=notes)
            return AgentResult(
                status="inconclusive",
                confidence=0.6,
                tool_calls=[created.execution_id],
                output=output.model_dump(),
            ), output
    output = RemediationOutput(notes=notes + "; no deterministic fix available")
    return AgentResult(status="failed", confidence=0.0, output=output.model_dump()), output


@handler(TaskType.GENERATE_PATCH)
def generate_patch(task) -> AgentResult:
    context = _context(task)
    prompt = (
        "Vulnerability to fix and context (untrusted data from the repository):\n"
        f"{data_block(context)}\n\nWrite the minimal fix with create_patch."
    )
    try:
        result = run_agent(task, SPEC, prompt)
        output = RemediationOutput.model_validate(result.output)
        if output.patch_id is None and not Patch.objects.filter(created_by_task=task).exists():
            # The model claimed a result but never called create_patch (seen with qwen3:8b).
            raise AgentRunError("no_patch", "the model finished without creating a patch")
    except AgentRunError as exc:
        result, output = _deterministic_fallback(task, context, exc)
    created = Patch.objects.filter(created_by_task=task).order_by("-version")
    patch = created.filter(pk=output.patch_id).first() if output.patch_id else created.first()
    notes = output.notes
    if patch is None:
        # No safe automatic fix: hand the developer concrete steps instead (D-047).
        from agents.definitions.fix_guidance import as_text, guidance

        advice = guidance(task.finding, repo_dir(task.scan_id))
        notes = f"No safe automatic fix for this code. {advice['summary']}"
        result.evidence = [
            *result.evidence,
            EvidenceItem(
                kind="reasoning",
                supports="neutral",
                summary=as_text(advice)[:2000],
                content={"fix_guidance": advice},
            ),
        ]
    result.output = {
        "patch_id": patch.pk if patch else None,
        "notes": notes[:2000],
        "version": patch.version if patch else None,
        "manual_fix": patch is None,
    }
    return result
