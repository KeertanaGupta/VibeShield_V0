"""RUN_STATIC_SCANS handler (Feature 4).

Deterministic — no LLM. Runs the three scanners through the Tool Executor as the Security
Analyzer agent (so every scanner run is whitelisted and audited) and returns the normalized
findings. ANALYZE_FINDINGS (Feature 5) turns them into Finding records.
"""

from __future__ import annotations

from agents.handlers import handler
from agents.models import TaskType
from agents.schemas import AgentResult, EvidenceItem
from tools.executor import execute_tool

CALLER = "security_analyzer"
SCANNERS = (
    ("run_semgrep", {}),
    ("run_secret_scan", {"include_history": True}),
    ("run_dependency_scan", {}),
)


def _enabled(task) -> set[str]:
    settings = task.scan.project.scan_settings or {}
    return set(settings.get("enabled_categories") or [])


@handler(TaskType.RUN_STATIC_SCANS)
def run_static_scans(task) -> AgentResult:
    enabled = _enabled(task)
    findings: list[dict] = []
    summary: dict[str, dict] = {}
    execution_ids: list[int] = []
    failures = 0
    for tool_name, arguments in SCANNERS:
        result = execute_tool(tool_name, arguments, caller=CALLER, agent_task=task)
        execution_ids.append(result.execution_id)
        if not result.ok:
            failures += 1
            summary[tool_name] = {"status": result.status, "error": result.error}
            continue
        found = [f for f in result.output["findings"] if not enabled or f["category"] in enabled]
        findings.extend(found)
        summary[tool_name] = {"status": "succeeded", "findings": len(found)}
    if failures == len(SCANNERS):
        raise RuntimeError(f"all static scanners failed: {summary}")
    return AgentResult(
        status="succeeded" if failures == 0 else "inconclusive",
        confidence=1.0 if failures == 0 else 0.5,
        tool_calls=execution_ids,
        evidence=[
            EvidenceItem(
                kind="scanner_output",
                summary=f"{tool}: {info.get('findings', info.get('status'))}",
            )
            for tool, info in summary.items()
        ],
        output={"findings": findings, "summary": summary},
    )
