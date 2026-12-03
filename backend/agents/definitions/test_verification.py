"""Test/Verification Agent (Feature 9) — RUN_TESTS and RECORD_VERIFICATION (D-011).

RUN_TESTS: apply the patch to an isolated copy, start it in the sandbox (dependency fixes get a
regenerated lockfile), run the app's tests, then the security regression (replay the recorded
exploit, or re-scan for secrets/dependencies). Always stops the sandbox.

RECORD_VERIFICATION: deterministic verdict — fixed only if the app starts, the tests pass and
the exploit/finding is gone. Records TestRuns, after-fix evidence and the final diff.
"""

from __future__ import annotations

from agents.handlers import handler
from agents.models import TaskType
from agents.schemas import AgentResult, EvidenceItem
from findings.models import Evidence
from remediation.models import Patch, PatchStatus, TestRun, TestRunStatus
from sandbox.models import SandboxRun
from tools.executor import execute_tool

KEY = "test_verification"


def _tool(task, name, **arguments):
    return execute_tool(name, arguments, caller=KEY, agent_task=task)


def _record_test_run(task, patch, sandbox_run, kind, result) -> None:
    output = result.output or {}
    if output.get("skipped"):
        status, passed = TestRunStatus.SUCCEEDED, None
    elif kind == "security_regression":
        passed = result.ok and not output.get("vulnerable", True)
        status = TestRunStatus.SUCCEEDED if result.ok else TestRunStatus.FAILED
    else:
        passed = result.ok and output.get("passed", False)
        status = TestRunStatus.SUCCEEDED if result.ok else TestRunStatus.FAILED
    summary = {
        k: output.get(k)
        for k in (
            "summary",
            "before",
            "after",
            "method",
            "skipped",
            "reason",
            "vulnerable",
            "exit_code",
            "generated",
        )
        if k in output
    }
    TestRun.objects.create(
        finding=task.finding,
        patch=patch,
        sandbox_run=sandbox_run,
        kind=kind,
        status=status,
        command=output.get("command", output.get("method", "")) or "",
        passed=passed,
        summary=summary,
        output_excerpt=(output.get("output") or str(result.error or ""))[-5000:],
        error=result.error,
    )


def affected_apps(sandbox_run, patch) -> list[str]:
    """Apps whose tests must pass: the one the sandbox runs + every app the patch touches."""
    from scans.apps import app_for_file

    runtime = sandbox_run.runtime or {}
    apps = runtime.get("apps") or []
    paths = [runtime.get("app_root", ".")]
    for file_path in patch.files_changed or []:
        app = app_for_file(apps, file_path)
        if app and app["path"] not in paths and app.get("role") != "workspace":
            paths.append(app["path"])
    return paths[:4]


@handler(TaskType.RUN_TESTS)
def run_tests(task) -> AgentResult:
    patch = Patch.objects.get(pk=task.input["patch_id"], finding=task.finding)
    calls = []
    applied = _tool(task, "apply_patch_to_workspace", patch_id=patch.pk)
    calls.append(applied.execution_id)
    if not applied.ok:
        return AgentResult(
            status="failed",
            confidence=1.0,
            tool_calls=calls,
            output={
                "patch_id": patch.pk,
                "applied": False,
                "app_starts": False,
                "tests_passed": False,
                "exploit_blocked": False,
                "reason": f"patch does not apply: {applied.error}",
            },
        )
    started = _tool(task, "start_sandbox", workspace="patched", patch_id=patch.pk)
    calls.append(started.execution_id)
    if not started.ok:
        return AgentResult(
            status="failed",
            confidence=1.0,
            tool_calls=calls,
            output={
                "patch_id": patch.pk,
                "applied": True,
                "app_starts": False,
                "tests_passed": False,
                "exploit_blocked": False,
                "reason": f"patched app does not start: {(started.error or {}).get('message')}",
            },
        )
    sandbox_run = SandboxRun.objects.get(pk=started.output["sandbox_run_id"])
    targets = affected_apps(sandbox_run, patch)
    suites: list[tuple[str, object]] = []
    try:
        for app in targets:
            suites.append(("unit", _tool(task, "run_unit_tests", app=app)))
            suites.append(("integration", _tool(task, "run_integration_tests", app=app)))
        regression = _tool(task, "run_security_regression")
    finally:
        calls.append(_tool(task, "stop_sandbox").execution_id)
    calls += [r.execution_id for _, r in suites] + [regression.execution_id]
    for kind, result in [*suites, ("security_regression", regression)]:
        _record_test_run(task, patch, sandbox_run, kind, result)

    def suite_ok(result) -> bool:
        return result.ok and (result.output.get("skipped") or result.output.get("passed"))

    unit = next(r for k, r in suites if k == "unit")
    integration = next(r for k, r in suites if k == "integration")
    tests_passed = all(suite_ok(result) for _, result in suites)
    exploit_blocked = regression.ok and not regression.output.get("vulnerable", True)
    return AgentResult(
        status="succeeded",
        confidence=1.0,
        tool_calls=calls,
        evidence=[
            EvidenceItem(
                kind="test_output",
                supports="for" if tests_passed and exploit_blocked else "against",
                summary=f"tests {'passed' if tests_passed else 'FAILED'}; exploit "
                f"{'blocked' if exploit_blocked else 'STILL WORKS'}",
            )
        ],
        output={
            "patch_id": patch.pk,
            "applied": True,
            "app_starts": True,
            "tests_passed": bool(tests_passed),
            "exploit_blocked": bool(exploit_blocked),
            "unit": {k: unit.output.get(k) for k in ("skipped", "passed", "summary")}
            if unit.ok
            else {"error": unit.error},
            "integration": {k: integration.output.get(k) for k in ("skipped", "passed")}
            if integration.ok
            else {"error": integration.error},
            "regression": {
                k: regression.output.get(k)
                for k in ("method", "vulnerable", "before", "after", "check", "note")
            }
            if regression.ok
            else {"error": regression.error},
        },
    )


@handler(TaskType.RECORD_VERIFICATION)
def record_verification(task) -> AgentResult:
    data = task.input
    patch = Patch.objects.get(pk=data["patch_id"], finding=task.finding)
    fixed = bool(
        data.get("app_starts") and data.get("tests_passed") and data.get("exploit_blocked")
    )
    regression = data.get("regression") or {}
    reasons = []
    if not data.get("app_starts", False):
        reasons.append(data.get("reason") or "patched app did not start")
    if not data.get("tests_passed", False):
        reasons.append("existing tests failed after the patch")
    if not data.get("exploit_blocked", False):
        reasons.append(
            "the exploit still works"
            if regression.get("vulnerable")
            else (data.get("reason") or "security regression could not run")
        )
    rules_learned: list[str] = []
    if fixed:
        from findings.memory import remember

        rules_learned = [rule.key for rule in remember(task.finding)]  # Feature 19
        final = _tool(task, "generate_diff", patch_id=patch.pk)
        if final.ok and final.output["diff"]:
            patch.diff = final.output["diff"]
            patch.files_changed = final.output["files_changed"]
    patch.status = PatchStatus.TESTED_OK if fixed else PatchStatus.TESTED_FAILED
    patch.save()
    after = regression.get("after") or {}
    before = regression.get("before") or {}
    Evidence.objects.create(
        finding=task.finding,
        kind="test_output",
        produced_by=task,
        supports="for" if fixed else "against",
        content={
            "summary": (
                "Verified fixed: exploit blocked and tests pass"
                if fixed
                else "Not fixed: " + "; ".join(reasons)
            ),
            "phase": "after_fix",
            "patch_id": patch.pk,
            "regression": regression,
            "exploit_status": {"before": before.get("status"), "after": after.get("status")}
            if isinstance(after, dict)
            else {},
            "tests": {"unit": data.get("unit"), "integration": data.get("integration")},
        },
    )
    return AgentResult(
        status="succeeded",
        confidence=1.0,
        next_action={
            "recommendation": "HUMAN_REVIEW" if fixed else "RETRY_REMEDIATION",
            "reason": "; ".join(reasons)[:2000] if reasons else "all checks passed",
        },
        output={
            "fixed": fixed,
            "patch_id": patch.pk,
            "reasons": reasons,
            "exploit": {
                "before": before.get("status"),
                "after": after.get("status") if isinstance(after, dict) else after,
            },
            "tests_passed": bool(data.get("tests_passed")),
            "rules_learned": rules_learned,
        },
    )
