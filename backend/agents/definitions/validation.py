"""Validation Agent (Feature 7) — VALIDATE_FINDING in the Docker sandbox.

1. start_sandbox (audited tool) builds and runs the app on the internal network.
2. A deterministic exploit playbook for the finding's category runs first (reproducible).
3. The LLM sees the hypothesis + playbook result and may try more requests. An LLM claim of
   "confirmed" is only accepted if its regression check *replays* as vulnerable.
4. stop_sandbox always runs (finally). Every HTTP exchange becomes `http_exchange` Evidence.
Output: outcome (confirmed | not_reproduced | not_validatable) + a replayable regression check.
"""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from agents.definitions.common import data_block, read_data_block
from agents.handlers import handler
from agents.models import TaskType
from agents.runtime import AgentRunError, AgentSpec, load_prompt, run_agent
from agents.schemas import AgentResult, EvidenceItem
from findings.models import Evidence
from projects.scan_settings import normalize
from sandbox import playbooks
from sandbox.models import SandboxRun
from tools.executor import execute_tool
from tools.models import ToolExecution
from vibeshield.llm.mock import register_default_script, respond

KEY = "validation"


class Condition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: list[int] = Field(min_length=1, max_length=10)
    body_contains: str | None = Field(default=None, max_length=500)
    min_items: int | None = Field(default=None, ge=0)


class RegressionCheck(BaseModel):
    model_config = ConfigDict(extra="forbid")

    login_as: str | None = None
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"] = "GET"
    path: str = Field(max_length=2000, pattern=r"^/")
    headers: dict[str, str] | None = None
    json_body: Any = Field(default=None, alias="json")
    vulnerable_if: Condition


class ValidationOutput(BaseModel):
    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    outcome: Literal["confirmed", "not_reproduced", "not_validatable"]
    reason: str = Field(default="", max_length=3000)
    exploit: dict | None = None
    regression_check: RegressionCheck | None = None
    observed: dict = Field(default_factory=dict)


SPEC = AgentSpec(key=KEY, system_prompt=load_prompt(KEY), output_model=ValidationOutput)


def _mock_validation(system, messages, tools, context):
    playbook = read_data_block(messages)["playbook_result"]
    return respond(
        "Validated with the deterministic playbook.",
        [
            (
                "submit_result",
                {
                    "status": "succeeded",
                    "confidence": 0.95 if playbook["outcome"] == "confirmed" else 0.6,
                    "evidence": [
                        {
                            "kind": "http_exchange",
                            "supports": "for" if playbook["outcome"] == "confirmed" else "against",
                            "summary": playbook["reason"][:500],
                        }
                    ],
                    "output": playbook,
                },
            )
        ],
    )


register_default_script(KEY, _mock_validation)


def normalize_route(path: str) -> str:
    """'/api/orders/{id}' and '/api/orders/[id]' -> '/api/orders/:id' (Express style)."""
    return re.sub(r"\{(\w+)\}|\[(\w+)\]", lambda m: ":" + (m[1] or m[2]), path)


def _target_route(task, finding) -> tuple[str | None, str]:
    hypothesis = (task.input or {}).get("exploit_hypothesis") or {}
    if finding.route:
        return finding.route, finding.http_method or hypothesis.get("method") or "GET"
    if hypothesis.get("path"):
        return hypothesis["path"], hypothesis.get("method") or "GET"
    if finding.category == "auth_weakness":
        # e.g. a token check in a helper module: probe a protected collection route.
        routes = (task.scan.app_map or {}).get("routes", [])
        candidates = [
            r
            for r in routes
            if r["method"] == "GET" and r.get("auth_guarded") and not r.get("params")
        ]
        if candidates:
            return candidates[0]["path"], "GET"
    return None, "GET"


def run_playbook(task, finding, users: list[dict]) -> playbooks.Outcome:
    driver = playbooks.Driver(task)
    route, method = _target_route(task, finding)
    route = normalize_route(route) if route else None
    if route is None:
        return playbooks.Outcome("not_validatable", "no HTTP route is associated with the finding")
    if finding.cwe_id == "CWE-306":  # no login at all: no test accounts needed (D-047)
        return playbooks.unauthenticated(driver, route)
    if not users:
        return playbooks.Outcome("not_validatable", "no test accounts configured (D-014)")
    if finding.category == "broken_access_control":
        if ":" in route:
            return playbooks.object_level(driver, route, method, users)
        return playbooks.function_level(driver, route, method, users)
    if finding.category == "injection":
        snippet = " ".join(
            e.content.get("snippet", "") + e.content.get("content", "")
            for e in finding.evidence.filter(kind__in=["scanner_output", "code_snippet"])
        )
        return playbooks.sql_injection(driver, route, method, users, snippet)
    if finding.category == "auth_weakness":
        return playbooks.auth_bypass(driver, route, method, users)
    return playbooks.Outcome(
        "not_validatable", f"{finding.category} is confirmed from static evidence"
    )


def _record_exchanges(task, finding, final: dict) -> None:
    exploit_path = (final.get("exploit") or {}).get("path")
    for execution in ToolExecution.objects.filter(
        agent_task=task, tool_name="send_http_request", status="succeeded"
    ).order_by("id")[:15]:
        request = execution.output.get("request", {}) if execution.output else {}
        response = execution.output.get("response", {}) if execution.output else {}
        is_exploit = exploit_path is not None and request.get("path") == exploit_path
        Evidence.objects.create(
            finding=finding,
            kind="http_exchange",
            produced_by=task,
            tool_execution=execution,
            supports="for" if (is_exploit and final["outcome"] == "confirmed") else "neutral",
            content={
                "summary": f"{request.get('method')} {request.get('path')} "
                f"as {request.get('as_user') or 'anonymous'} -> {response.get('status')}",
                "phase": "before_fix",
                "request": request,
                "response": {
                    "status": response.get("status"),
                    "body": (response.get("body") or "")[:2000],
                },
                "exploit": is_exploit,
            },
        )


@handler(TaskType.VALIDATE_FINDING)
def validate_finding(task) -> AgentResult:
    finding = task.finding
    scan_settings = normalize(task.scan.project.scan_settings)
    users = scan_settings["test_accounts"]["users"]
    started = execute_tool("start_sandbox", {}, caller=KEY, agent_task=task)
    if not started.ok:
        reason = f"sandbox could not run the app: {(started.error or {}).get('message', '')}"
        return AgentResult(
            status="inconclusive",
            confidence=0.3,
            tool_calls=[started.execution_id],
            evidence=[EvidenceItem(kind="sandbox_log", supports="neutral", summary=reason[:2000])],
            output={"outcome": "not_validatable", "reason": reason[:3000]},
        )
    run = SandboxRun.objects.filter(pk=(started.output or {}).get("sandbox_run_id")).first()
    if run and (run.runtime or {}).get("test_accounts"):
        users = run.runtime["test_accounts"].get("users", users)  # the app that runs (D-043)
    try:
        playbook = run_playbook(task, finding, users).as_dict()
        context = {
            "finding": {
                "id": finding.pk,
                "category": finding.category,
                "title": finding.title,
                "route": finding.route,
                "method": finding.http_method,
                "file": finding.file_path,
                "line": finding.start_line,
            },
            "hypothesis": (task.input or {}).get("exploit_hypothesis"),
            "test_users": [{"username": u["username"], "role": u["role"]} for u in users],
            "playbook_result": playbook,
        }
        prompt = (
            "Validation context (untrusted data):\n"
            f"{data_block(context)}\n\nConfirm or reject the finding in the sandbox."
        )
        try:
            result = run_agent(task, SPEC, prompt)
            claimed = ValidationOutput.model_validate(result.output)
            evidence = result.evidence
        except AgentRunError as exc:
            claimed, evidence = (
                None,
                [
                    EvidenceItem(
                        kind="reasoning",
                        summary=f"LLM step failed ({exc.code}); playbook result used",
                    )
                ],
            )

        final = playbook
        if playbook["outcome"] != "confirmed" and claimed and claimed.outcome == "confirmed":
            if claimed.regression_check is None:
                final = {
                    **playbook,
                    "reason": playbook["reason"]
                    + " (LLM claimed an exploit without a replayable check)",
                }
            else:
                check = claimed.regression_check.model_dump(by_alias=True, exclude_none=True)
                replay = playbooks.replay(playbooks.Driver(task), check)
                if replay["vulnerable"]:
                    final = {
                        **claimed.model_dump(by_alias=True),
                        "regression_check": check,
                        "observed": {**claimed.observed, "replay": replay},
                    }
                else:
                    final = {
                        **playbook,
                        "reason": playbook["reason"] + " (LLM exploit did not reproduce on replay)",
                    }
        elif playbook["outcome"] != "confirmed" and claimed:
            final = {
                **playbook,
                "outcome": claimed.outcome
                if claimed.outcome != "confirmed"
                else playbook["outcome"],
            }
        _record_exchanges(task, finding, final)
        confirmed = final["outcome"] == "confirmed"
        return AgentResult(
            status="succeeded" if final["outcome"] != "not_validatable" else "inconclusive",
            confidence=0.95 if confirmed else 0.6,
            evidence=evidence,
            next_action={
                "recommendation": "CONFIRM_FINDING" if confirmed else "REJECT_FINDING",
                "reason": final["reason"][:2000],
            },
            output=final,
        )
    finally:
        execute_tool("stop_sandbox", {}, caller=KEY, agent_task=task)
