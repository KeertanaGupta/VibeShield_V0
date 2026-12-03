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
    result = _run_script(ctx, "test", "unit", args.app)
    if result.get("skipped"):
        # The project has no tests of its own: run VibeShield's generated checks (D-050).
        generated = _generated_unit_checks(ctx, args.app)
        if generated is not None:
            return generated
    return result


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
    result = _run_script(ctx, name, "integration", args.app)
    if result.get("skipped") and app_path == (run.runtime or {}).get("app_root", "."):
        # No integration tests: smoke-test the running (fixed) app's routes (D-050).
        return _generated_smoke_test(ctx, run, app_path)
    return result


# --- generated checks for projects without tests (D-050) --------------------------------------

JS_EXT = (".js", ".cjs", ".mjs")
TS_EXT = (".ts", ".tsx", ".mts", ".cts")


def _changed_files(run, app_path: str) -> list[str]:
    """Files the patch under test changed, relative to the app folder."""
    patch = getattr(run, "patch", None)
    prefix = "" if app_path in ("", ".") else app_path.rstrip("/") + "/"
    files = []
    for path in (patch.files_changed if patch else []) or []:
        if path.startswith(prefix):
            files.append(path[len(prefix) :])
    return files


def _generated_unit_checks(ctx: ToolContext, app: str | None) -> dict | None:
    """Fast checks that need no test files: every changed file still parses / compiles, and
    after a dependency upgrade the installed packages are still consistent."""
    import shlex

    from sandbox.lifecycle import SandboxError, run_command

    run = _require_run(ctx)
    app_path = _app_path(run, app)
    files = _changed_files(run, app_path)
    root = Path(run.workspace_ref) / app_path
    python = _runtime(run, app_path) == "python"
    checks: list[tuple[str, str]] = []  # (description, shell command)
    if python:
        py = [f for f in files if f.endswith(".py")]
        if py:
            checks.append(("Python files compile", "python -m py_compile " + shlex.join(py)))
        if any(f.endswith((".txt", ".in", ".toml", ".cfg")) or f == "setup.py" for f in files):
            checks.append(("Installed packages are consistent (pip check)", "pip check"))
    else:
        for f in [f for f in files if f.endswith(JS_EXT)][:20]:
            checks.append((f"{f} parses", "node --check " + shlex.quote(f)))
        for f in [f for f in files if f.endswith(".json")][:10]:
            checks.append(
                (
                    f"{f} is valid JSON",
                    "node -e "
                    + shlex.quote(f"JSON.parse(require('fs').readFileSync({f!r},'utf8'))"),
                )
            )
        ts = [f for f in files if f.endswith(TS_EXT)]
        if ts and (root / "tsconfig.json").is_file():
            # Only type errors in the files the fix changed count: older errors elsewhere in the
            # project are not the fix's fault.
            patterns = " ".join(shlex.quote(f + "(") for f in ts)
            checks.append(
                (
                    "Changed TypeScript files type-check (tsc --noEmit)",
                    "if [ -x node_modules/.bin/tsc ]; then "
                    "out=$(node_modules/.bin/tsc --noEmit -p . 2>&1); "
                    f"printf '%s\\n' {patterns} > /tmp/vs-ts; "
                    "! printf '%s\\n' \"$out\" | grep -F -f /tmp/vs-ts; "
                    "else echo 'TypeScript is not installed: skipped'; fi",
                )
            )
        if "package.json" in files:
            checks.append(
                (
                    "Installed packages match package.json (npm ls)",
                    "! npm ls --depth=0 --omit=dev 2>&1 | grep -E 'missing:|invalid:|UNMET'",
                )
            )
    if not checks:
        return None
    script = "; ".join(
        f"echo {shlex.quote('== ' + name)}; ({command}) && echo PASS || {{ echo FAIL; fails=1; }}"
        for name, command in checks
    )
    try:
        result = run_command(
            run,
            ["sh", "-c", f"fails=0; {script}; exit $fails"],
            timeout=240,
            label="unit-generated",
            app_path=app_path,
        )
    except SandboxError as exc:
        raise ToolError(str(exc)) from exc
    output = result["output"]
    failed = sum(1 for line in output.splitlines() if line.strip() == "FAIL")
    return {
        "skipped": False,
        "generated": True,
        "app": app_path,
        "command": "VibeShield checks: " + "; ".join(name for name, _ in checks),
        "passed": result["exit_code"] == 0 and not result["timed_out"],
        "exit_code": result["exit_code"],
        "timed_out": result["timed_out"],
        "summary": {"tests": len(checks), "pass": len(checks) - failed, "fail": failed},
        "output": output[-8000:],
        "duration_ms": result["duration_ms"],
    }


def _generated_smoke_test(ctx: ToolContext, run, app_path: str) -> dict:
    """Call every mapped GET route of the running fixed app, anonymously and as a test user.
    Fails when a route in a file the fix changed returns a server error (5xx) or the app stops
    answering; server errors elsewhere are reported as warnings (they predate the fix)."""
    import re as _re
    import time as _time

    from scans.models import Scan
    from tools.impl import runtime as rt

    started = _time.monotonic()
    prefix = "" if app_path in ("", ".") else app_path.rstrip("/") + "/"
    changed = {prefix + f for f in _changed_files(run, app_path)}
    routes = [
        r
        for r in (
            (Scan.objects.filter(pk=ctx.scan_id).values_list("app_map", flat=True).first()) or {}
        ).get("routes", [])
        if r.get("method") in ("GET", "ANY") and (r.get("file") or "").startswith(prefix)
    ]
    paths: dict[str, str] = {}
    for route in routes:
        path = _re.sub(r":\w+", "1", route.get("path") or "/")
        paths.setdefault(path, route.get("file") or "")
    paths.setdefault((run.runtime or {}).get("health_path") or "/", "")
    users = [
        u["username"] for u in ((run.runtime or {}).get("test_accounts") or {}).get("users", [])
    ][:1]
    results, broken, warnings = [], [], []
    base = run.runtime["base_url"]
    for path, file in list(paths.items())[:25]:
        for user in [None, *users]:
            headers = {"accept": "application/json"}
            if user:
                try:
                    name, value = rt.session_header(ctx, run, user)
                    headers[name] = value
                except Exception:  # noqa: BLE001 - login problems are not the fix's fault
                    continue
            try:
                status = rt._http(base, "GET", path, headers, None)["status"]
            except Exception as exc:  # noqa: BLE001 - the app stopped answering
                status = None
                broken.append(f"GET {path}: no response ({str(exc)[:80]})")
            who = user or "anonymous"
            results.append({"path": path, "as": who, "status": status})
            if status is not None and status >= 500:
                line = f"GET {path} as {who} → {status}"
                (broken if file in changed else warnings).append(line)
    checked = len(results)
    ok = checked - len(broken)
    lines = [f"{r['status'] or 'no response'}  GET {r['path']}  ({r['as']})" for r in results]
    if warnings:
        lines.append("Warnings (server errors in files the fix did not change):")
        lines += warnings
    return {
        "skipped": False,
        "generated": True,
        "app": app_path,
        "command": f"VibeShield smoke test: {len(paths)} route(s), anonymous"
        + (" + test user" if users else ""),
        "passed": not broken,
        "exit_code": 0 if not broken else 1,
        "timed_out": False,
        "summary": {
            "tests": checked,
            "pass": ok,
            "fail": checked - ok,
            "broken": broken[:10],
            "warnings": warnings[:10],
        },
        "output": "\n".join(lines)[-8000:],
        "duration_ms": int((_time.monotonic() - started) * 1000),
    }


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
        from findings.dependencies import finding_entries, fixable

        # Only packages that have a fixed release are expected to be gone (D-049).
        packages = {e["package"] for e in fixable(finding_entries(finding))}
        found = security.run_dependency_scan(patched, security.NoArgs())
        still = [
            f
            for f in found["findings"]
            if f["extra"].get("package") in packages and f["file"] == finding.file_path
        ]
        left = sorted({f"{f['extra']['package']}@{f['extra']['version']}" for f in still})
        return {
            "method": "rescan:osv-scanner",
            "vulnerable": bool(still),
            "packages": sorted(packages),
            "after": f"vulnerable versions remaining: {', '.join(left) or 'none'}",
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
