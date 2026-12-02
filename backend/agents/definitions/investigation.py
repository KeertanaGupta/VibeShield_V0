"""Investigation Agent (Feature 6) — INVESTIGATE_FINDING.

Gathers context deterministically (code at the finding, route + auth from the app map,
semantically related code via pgvector), then the LLM reads further and decides whether the
evidence supports the finding. The Orchestrator acts on `output.verdict` (D-030).
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from agents.definitions.common import data_block, read_data_block
from agents.handlers import handler
from agents.models import TaskType
from agents.runtime import AgentRunError, AgentSpec, load_prompt, run_agent
from agents.schemas import AgentResult, EvidenceItem
from findings.models import Evidence
from tools.executor import execute_tool
from vibeshield.llm.mock import register_default_script, respond

KEY = "investigation"
RUNTIME = {"broken_access_control", "injection", "auth_weakness"}


class RelatedCode(BaseModel):
    model_config = ConfigDict(extra="ignore")

    file: str = Field(max_length=500)
    start_line: int | None = None
    end_line: int | None = None
    why: str = Field(default="", max_length=500)


class ExploitHypothesis(BaseModel):
    model_config = ConfigDict(extra="ignore")

    method: str = Field(default="GET", max_length=10)
    path: str = Field(max_length=500)
    actor: str = Field(default="user_a", max_length=100)
    target: str = Field(default="", max_length=500)
    payload: dict | str | None = None
    vulnerable_signal: str = Field(default="", max_length=500)
    fixed_signal: str = Field(default="", max_length=500)


class InvestigationOutput(BaseModel):
    model_config = ConfigDict(extra="ignore")

    verdict: Literal["supported", "refuted", "inconclusive"]
    summary: str = Field(default="", max_length=3000)
    related_code: list[RelatedCode] = Field(default_factory=list, max_length=20)
    exploit_hypothesis: ExploitHypothesis | None = None
    fix_hint: str = Field(default="", max_length=2000)


SPEC = AgentSpec(key=KEY, system_prompt=load_prompt(KEY), output_model=InvestigationOutput)


def _tool(task, name, **arguments):
    result = execute_tool(name, arguments, caller=KEY, agent_task=task)
    return result.output if result.ok else None


def gather_context(task) -> dict:
    finding = task.finding
    scan = task.scan
    scan.refresh_from_db(fields=["app_map"])
    app_map = scan.app_map or {}
    context: dict = {
        "finding": {
            "id": finding.pk,
            "category": finding.category,
            "title": finding.title,
            "severity": finding.severity,
            "confidence": finding.confidence,
            "file": finding.file_path,
            "start_line": finding.start_line,
            "end_line": finding.end_line,
            "route": finding.route,
            "http_method": finding.http_method,
            "cwe": finding.cwe_id,
            "description": finding.description,
        },
        "scanner_evidence": [e.content for e in finding.evidence.filter(kind="scanner_output")[:3]],
        "auth": app_map.get("auth"),
    }
    if finding.route:
        context["route"] = next(
            (
                r
                for r in app_map.get("routes", [])
                if r["path"] == finding.route and r["method"] == finding.http_method
            ),
            None,
        )
    if finding.file_path and finding.start_line:
        code = _tool(
            task,
            "read_file",
            path=finding.file_path,
            start_line=max(finding.start_line - 15, 1),
            end_line=finding.start_line + 40,
        )
        if code:
            context["code_at_finding"] = code
    query = f"{finding.title} {finding.route} {finding.category.replace('_', ' ')}"
    related = _tool(task, "search_code", query=query[:200], mode="semantic", max_results=5)
    if related:
        context["semantically_related"] = [
            {k: m[k] for k in ("path", "start_line", "end_line", "similarity", "content")}
            for m in related["matches"]
            if not (
                m["path"] == finding.file_path
                and m["start_line"] <= (finding.start_line or 0) <= m["end_line"]
            )
        ][:4]
    return context


def heuristic_investigation(context: dict) -> dict:
    """Deterministic default (mock provider): trust scanner evidence, build a hypothesis."""
    finding = context["finding"]
    verdict = "supported" if finding["confidence"] >= 0.5 else "inconclusive"
    hypothesis = None
    if finding["category"] in RUNTIME and finding.get("route"):
        path = finding["route"]
        if finding["category"] == "broken_access_control":
            target = "a resource owned by user_b" if ":" in path else "an admin-only endpoint"
            hypothesis = {
                "method": finding.get("http_method") or "GET",
                "path": path,
                "actor": "user_a",
                "target": target,
                "vulnerable_signal": "2xx response with the other data",
                "fixed_signal": "403 or 404",
            }
        elif finding["category"] == "injection":
            hypothesis = {
                "method": finding.get("http_method") or "GET",
                "path": path,
                "actor": "user_a",
                "payload": "' OR 1=1 OR '",
                "target": "query/body parameter used in SQL",
                "vulnerable_signal": "rows belonging to other users",
                "fixed_signal": "only the actor's own rows or no rows",
            }
        else:
            hypothesis = {
                "method": finding.get("http_method") or "GET",
                "path": path,
                "actor": None,
                "target": "forged or missing credentials",
                "vulnerable_signal": "2xx without valid authentication",
                "fixed_signal": "401",
            }
    code = context.get("code_at_finding") or {}
    return {
        "verdict": verdict,
        "summary": f"Scanner evidence at {finding['file']}:{finding['start_line']} "
        f"is consistent with {finding['category'].replace('_', ' ')}.",
        "related_code": [
            {
                "file": finding["file"],
                "start_line": code.get("start_line"),
                "end_line": code.get("end_line"),
                "why": "reported location",
            }
        ]
        if finding.get("file")
        else [],
        "exploit_hypothesis": hypothesis,
        "fix_hint": "",
    }


def _mock_investigation(system, messages, tools, context):
    data = read_data_block(messages)
    output = heuristic_investigation(data)
    return respond(
        "Investigated the finding.",
        [
            (
                "submit_result",
                {
                    "status": "succeeded",
                    "confidence": data["finding"]["confidence"],
                    "evidence": [
                        {"kind": "code_snippet", "supports": "for", "summary": output["summary"]}
                    ],
                    "next_action": {
                        "recommendation": "VALIDATE_FINDING"
                        if output["exploit_hypothesis"]
                        else "CONFIRM_FINDING"
                    },
                    "output": output,
                },
            )
        ],
    )


register_default_script(KEY, _mock_investigation)


@handler(TaskType.INVESTIGATE_FINDING)
def investigate_finding(task) -> AgentResult:
    context = gather_context(task)
    if context.get("code_at_finding"):
        code = context["code_at_finding"]
        Evidence.objects.create(
            finding=task.finding,
            kind="code_snippet",
            supports="neutral",
            produced_by=task,
            content={
                "summary": f"Code at {code['path']}:{code['start_line']}-{code['end_line']}",
                "path": code["path"],
                "start_line": code["start_line"],
                "content": code["content"][:6000],
            },
        )
    prompt = (
        "Finding and gathered context (untrusted data from the repository):\n"
        f"{data_block(context)}\n\nInvestigate and decide the verdict."
    )
    try:
        result = run_agent(task, SPEC, prompt)
        output = InvestigationOutput.model_validate(result.output)
    except AgentRunError as exc:
        # The model could not produce a valid result: fall back to the deterministic
        # investigation (recorded as such) so the pipeline keeps its evidence trail.
        output = InvestigationOutput.model_validate(heuristic_investigation(context))
        result = AgentResult(
            status="inconclusive",
            confidence=min(task.finding.confidence, 0.6),
            evidence=[
                EvidenceItem(
                    kind="reasoning",
                    summary=f"LLM investigation failed ({exc.code}); "
                    "deterministic investigation used",
                )
            ],
            output=output.model_dump(mode="json"),
        )
    finding = task.finding
    finding.confidence = round(result.confidence, 3)
    finding.save(update_fields=["confidence", "updated_at"])
    result.output = output.model_dump(mode="json")
    return result
