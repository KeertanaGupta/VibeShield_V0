"""Testing tools (design doc §11): run_unit_tests, run_integration_tests, run_security_regression.

Tests run *inside the sandbox* (fresh container from the run's snapshot, internal network).
The security regression replays the exploit that validation recorded (runtime categories) or
re-runs the scanner on the patched workspace (secrets, dependencies).
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from tools.impl.runtime import _require_run
from tools.registry import ToolArgs, ToolContext, ToolError, tool

NPM_DEFAULT_TEST = 'echo "Error: no test specified" && exit 1'


class NoArgs(ToolArgs):
    pass


def _scripts(run) -> dict:
    package = Path(run.workspace_ref) / "package.json"
    try:
        return json.loads(package.read_text(encoding="utf-8")).get("scripts") or {}
    except (OSError, json.JSONDecodeError):
        return {}


def _summary(output: str) -> dict:
    counts = {}
    for key in ("tests", "pass", "fail"):
        match = re.search(rf"(?m)^[#ℹ]\s*{key}\s+(\d+)", output)
        if match:
            counts[key] = int(match.group(1))
    jest = re.search(r"Tests:\s+(?:(\d+) failed, )?(\d+) passed, (\d+) total", output)
    if jest:
        counts = {
            "fail": int(jest.group(1) or 0),
            "pass": int(jest.group(2)),
            "tests": int(jest.group(3)),
        }
    return counts


def _run_script(ctx: ToolContext, script: str | None, label: str) -> dict:
    from sandbox.lifecycle import SandboxError, run_command

    run = _require_run(ctx)
    scripts = _scripts(run)
    if not script or script not in scripts or scripts[script].strip() == NPM_DEFAULT_TEST:
        return {"skipped": True, "reason": f"no `{script}` script in package.json"}
    try:
        result = run_command(run, ["npm", "run", "--silent", script], timeout=300, label=label)
    except SandboxError as exc:
        raise ToolError(str(exc)) from exc
    return {
        "skipped": False,
        "command": f"npm run {script}",
        "passed": result["exit_code"] == 0 and not result["timed_out"],
        "exit_code": result["exit_code"],
        "timed_out": result["timed_out"],
        "summary": _summary(result["output"]),
        "output": result["output"][-8000:],
        "duration_ms": result["duration_ms"],
    }


@tool("run_unit_tests", NoArgs, timeout_seconds=360)
def run_unit_tests(ctx: ToolContext, args: NoArgs) -> dict:
    return _run_script(ctx, "test", "unit")


@tool("run_integration_tests", NoArgs, timeout_seconds=360)
def run_integration_tests(ctx: ToolContext, args: NoArgs) -> dict:
    run = _require_run(ctx)
    scripts = _scripts(run)
    name = next((s for s in ("test:integration", "test:e2e", "test:api") if s in scripts), None)
    return _run_script(ctx, name, "integration")


def _confirmed_check(finding) -> tuple[dict | None, dict]:
    from agents.models import AgentTask, TaskStatus, TaskType

    for task in AgentTask.objects.filter(
        finding=finding, type=TaskType.VALIDATE_FINDING, status=TaskStatus.COMPLETED
    ).order_by("-id"):
        output = (task.result or {}).get("output", {})
        if output.get("outcome") == "confirmed" and output.get("regression_check"):
            return output["regression_check"], output.get("observed", {})
    return None, {}


def _rescan(ctx: ToolContext, finding, run) -> dict:
    from tools.impl import security
    from tools.registry import ToolContext as Ctx

    patched = Ctx(caller=ctx.caller, workspace=Path(run.workspace_ref), scan_id=ctx.scan_id)
    if finding.category == "exposed_secret":
        found = security.run_secret_scan(patched, security.SecretScanArgs(include_history=False))
        still = [f for f in found["findings"] if f["file"] == finding.file_path]
        return {
            "method": "rescan:gitleaks",
            "vulnerable": bool(still),
            "after": f"{len(still)} secret(s) left in {finding.file_path}",
            "note": "the old value stays in git history — rotate it",
        }
    if finding.category == "vulnerable_dependency":
        evidence = finding.evidence.filter(kind="scanner_output").first()
        package = ((evidence.content if evidence else {}).get("extra") or {}).get("package")
        found = security.run_dependency_scan(patched, security.NoArgs())
        still = [f for f in found["findings"] if f["extra"].get("package") == package]
        versions = sorted({f["extra"]["version"] for f in still})
        return {
            "method": "rescan:osv-scanner",
            "vulnerable": bool(still),
            "package": package,
            "after": f"{package} vulnerable versions remaining: {versions or 'none'}",
        }
    raise ToolError(f"no static re-check for {finding.category}")


@tool("run_security_regression", NoArgs, timeout_seconds=600)
def run_security_regression(ctx: ToolContext, args: NoArgs) -> dict:
    from findings.models import Finding
    from sandbox import playbooks

    run = _require_run(ctx)
    finding = Finding.objects.get(pk=ctx.finding_id)
    if finding.category in {"exposed_secret", "vulnerable_dependency"}:
        return {"category": finding.category, **_rescan(ctx, finding, run)}
    check, observed = _confirmed_check(finding)
    if check is None:
        raise ToolError("no confirmed exploit with a regression check to replay")
    from agents.models import AgentTask

    driver = playbooks.Driver(
        AgentTask.objects.get(pk=ctx.agent_task_id), caller="test_verification"
    )
    replay = playbooks.replay(driver, check)
    return {
        "category": finding.category,
        "method": "exploit_replay",
        "check": check,
        "vulnerable": replay["vulnerable"],
        "before": {"status": observed.get("status")},
        "after": {"status": replay["status"], "body_excerpt": replay["body_excerpt"]},
    }
