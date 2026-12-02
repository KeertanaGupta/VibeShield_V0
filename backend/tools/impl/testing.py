"""Testing tools (design doc §11): run_unit_tests, run_integration_tests, run_security_regression.

Tests run *inside the sandbox* (fresh container from the run's snapshot, internal network).
The security regression replays the exploit that validation recorded (runtime categories) or
re-runs the scanner on the patched workspace (secrets, dependencies).
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from pydantic import Field

from tools.impl.runtime import _require_run
from tools.registry import ToolArgs, ToolContext, ToolDenied, ToolError, tool

NPM_DEFAULT_TEST = 'echo "Error: no test specified" && exit 1'


class NoArgs(ToolArgs):
    pass


class AppArgs(ToolArgs):
    # Monorepos (D-039): which app's tests to run; default = the app the sandbox runs.
    app: str | None = Field(default=None, max_length=200, pattern=r"^[A-Za-z0-9_./-]+$")


def _app_path(run, app: str | None) -> str:
    runtime = run.runtime or {}
    if app is None:
        return runtime.get("app_root", ".")
    known = {a["path"] for a in runtime.get("apps", [])} | {"."}
    if app not in known:
        raise ToolDenied(f"unknown app {app!r}; known apps: {sorted(known)}")
    return app


def _scripts(run, app_path: str = ".") -> dict:
    package = Path(run.workspace_ref) / app_path / "package.json"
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


def _runtime(run, app_path: str) -> str:
    app = next((a for a in (run.runtime or {}).get("apps", []) if a["path"] == app_path), None)
    return (app or {}).get("runtime", "node")


def _python_test_command(root: Path) -> list[str] | None:
    """pytest when the app has pytest tests or pytest-django config; Django's own runner
    (`manage.py test`) for Django apps with unittest-style tests (D-043)."""
    pytest_tests = (
        any(root.glob("test_*.py"))
        or any(root.glob("*_test.py"))
        or any(p for p in root.glob("**/test_*.py") if ".venv" not in p.parts)
    )
    manifest = ""
    for name in ("pytest.ini", "pyproject.toml", "setup.cfg", "tox.ini", "conftest.py"):
        if (root / name).is_file():
            manifest += (root / name).read_text(encoding="utf-8", errors="replace")
    pytest_django = "DJANGO_SETTINGS_MODULE" in manifest or "pytest_django" in manifest
    if (root / "manage.py").is_file() and not pytest_django:
        django_tests = any(p for p in root.glob("**/tests.py") if ".venv" not in p.parts) or any(
            p for p in root.glob("**/tests/__init__.py") if ".venv" not in p.parts
        )
        if django_tests or pytest_tests:
            return ["python", "manage.py", "test", "--noinput", "-v", "1"]
        return None
    if pytest_tests or pytest_django:
        return ["python", "-m", "pytest", "-q", "-p", "no:cacheprovider"]
    return None


def _python_counts(output: str) -> dict:
    counts = {}
    passed_m = re.search(r"(\d+) passed", output)
    failed_m = re.search(r"(\d+) (?:failed|error)", output)
    if passed_m or failed_m:
        counts = {
            "pass": int(passed_m.group(1)) if passed_m else 0,
            "fail": int(failed_m.group(1)) if failed_m else 0,
        }
    else:  # unittest / manage.py test: "Ran 12 tests" + "OK" / "FAILED (failures=2, errors=1)"
        ran = re.search(r"Ran (\d+) tests?", output)
        if ran:
            failures = sum(int(n) for n in re.findall(r"(?:failures|errors)=(\d+)", output))
            counts = {"pass": int(ran.group(1)) - failures, "fail": failures}
    if counts:
        counts["tests"] = counts["pass"] + counts["fail"]
    return counts


def _run_python_tests(run, app_path: str, script: str | None, label: str) -> dict:
    """Python apps (D-041, D-043): pytest or Django's test runner for unit tests; no separate
    integration suite."""
    from sandbox.lifecycle import SandboxError, run_command

    root = Path(run.workspace_ref) / app_path
    command = _python_test_command(root) if script == "test" else None
    if command is None:
        return {"skipped": True, "app": app_path, "reason": "no Python tests for this app"}
    try:
        result = run_command(run, command, timeout=600, label=f"{label}-py", app_path=app_path)
    except SandboxError as exc:
        raise ToolError(str(exc)) from exc
    return {
        "skipped": False,
        "app": app_path,
        "command": " ".join(command),
        "passed": result["exit_code"] == 0 and not result["timed_out"],
        "exit_code": result["exit_code"],
        "timed_out": result["timed_out"],
        "summary": _python_counts(result["output"]),
        "output": result["output"][-8000:],
        "duration_ms": result["duration_ms"],
    }


def _run_script(ctx: ToolContext, script: str | None, label: str, app: str | None = None) -> dict:
    from sandbox.lifecycle import SandboxError, run_command

    run = _require_run(ctx)
    app_path = _app_path(run, app)
    if _runtime(run, app_path) == "python":
        return _run_python_tests(run, app_path, script, label)
    scripts = _scripts(run, app_path)
    if not script or script not in scripts or scripts[script].strip() == NPM_DEFAULT_TEST:
        return {
            "skipped": True,
            "app": app_path,
            "reason": f"no `{script}` script in {app_path}/package.json",
        }
    try:
        result = run_command(
            run,
            ["npm", "run", "--silent", script],
            timeout=300,
            label=f"{label}-{app_path.replace('/', '-').strip('.-') or 'root'}",
            app_path=app_path,
        )
    except SandboxError as exc:
        raise ToolError(str(exc)) from exc
    return {
        "skipped": False,
        "app": app_path,
        "command": f"npm run {script}" + (f" (in {app_path})" if app_path != "." else ""),
        "passed": result["exit_code"] == 0 and not result["timed_out"],
        "exit_code": result["exit_code"],
        "timed_out": result["timed_out"],
        "summary": _summary(result["output"]),
        "output": result["output"][-8000:],
        "duration_ms": result["duration_ms"],
    }


@tool("run_unit_tests", AppArgs, timeout_seconds=360)
def run_unit_tests(ctx: ToolContext, args: AppArgs) -> dict:
    return _run_script(ctx, "test", "unit", args.app)


@tool("run_integration_tests", AppArgs, timeout_seconds=360)
def run_integration_tests(ctx: ToolContext, args: AppArgs) -> dict:
    """Integration tests; for a frontend app without them, a production build is the check."""
    run = _require_run(ctx)
    app_path = _app_path(run, args.app)
    scripts = _scripts(run, app_path)
    name = next((s for s in ("test:integration", "test:e2e", "test:api") if s in scripts), None)
    role = next(
        (a.get("role") for a in (run.runtime or {}).get("apps", []) if a["path"] == app_path), None
    )
    if name is None and role == "frontend" and "build" in scripts:
        name = "build"
    return _run_script(ctx, name, "integration", args.app)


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
    if finding.source == "semgrep":
        rule = finding.evidence.filter(kind="scanner_output").first() or None
        rule_id = ((rule.content if rule else {}).get("summary") or "").split("rule ")[-1]
        found = security.run_semgrep(patched, security.SemgrepArgs(paths=["."]))
        still = [
            f
            for f in found["findings"]
            if f["file"] == finding.file_path and (not rule_id or f["rule_id"] == rule_id)
        ]
        return {
            "method": "rescan:semgrep",
            "vulnerable": bool(still),
            "after": f"{len(still)} match(es) of {rule_id or 'the rule'} left in "
            f"{finding.file_path}",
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
        # confirmed from static evidence (e.g. frontend code): re-scan the patched code
        return {"category": finding.category, **_rescan(ctx, finding, run)}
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
