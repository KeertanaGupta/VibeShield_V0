"""D-050: checks VibeShield generates when a project has no tests of its own."""

from types import SimpleNamespace

import pytest

from sandbox import lifecycle
from tools.impl import runtime as rt
from tools.impl import testing

pytestmark = pytest.mark.django_db


def fake_run(tmp_path, files, **runtime):
    return SimpleNamespace(
        patch=SimpleNamespace(files_changed=files),
        workspace_ref=str(tmp_path),
        runtime={"app_root": ".", "base_url": "http://sbx", **runtime},
    )


def test_unit_checks_cover_changed_files(tmp_path, monkeypatch):
    run = fake_run(tmp_path, ["src/app.js", "package.json", "README.md"])
    monkeypatch.setattr(testing, "_require_run", lambda ctx: run)
    seen = {}

    def run_command(run_, argv, **kwargs):
        seen["script"] = argv[-1]
        return {
            "exit_code": 1,
            "timed_out": False,
            "duration_ms": 3,
            "output": "== src/app.js parses\nPASS\n== npm ls\nFAIL\n",
        }

    monkeypatch.setattr(lifecycle, "run_command", run_command)
    result = testing._generated_unit_checks(SimpleNamespace(), None)
    assert "node --check src/app.js" in seen["script"]
    assert "npm ls --depth=0" in seen["script"]
    assert "README.md" not in seen["script"]
    assert result["generated"] and result["passed"] is False
    # src/app.js parses + package.json is valid JSON + npm ls
    assert result["summary"] == {"tests": 3, "pass": 2, "fail": 1}


def test_no_unit_checks_when_nothing_checkable_changed(tmp_path, monkeypatch):
    run = fake_run(tmp_path, ["README.md"])
    monkeypatch.setattr(testing, "_require_run", lambda ctx: run)
    assert testing._generated_unit_checks(SimpleNamespace(), None) is None


def test_python_unit_checks_compile_and_pip_check(tmp_path, monkeypatch):
    run = fake_run(
        tmp_path,
        ["api/main.py", "api/requirements.txt"],
        apps=[{"path": "api", "runtime": "python"}],
    )
    monkeypatch.setattr(testing, "_require_run", lambda ctx: run)
    seen = {}
    monkeypatch.setattr(
        lifecycle,
        "run_command",
        lambda r, argv, **k: (
            seen.update(script=argv[-1], app=k["app_path"])
            or {"exit_code": 0, "timed_out": False, "duration_ms": 1, "output": "PASS\nPASS\n"}
        ),
    )
    result = testing._generated_unit_checks(SimpleNamespace(), "api")
    assert "python -m py_compile main.py" in seen["script"] and "pip check" in seen["script"]
    assert seen["app"] == "api" and result["passed"] is True


def test_smoke_test_fails_only_for_routes_the_fix_changed(tmp_path, scan, monkeypatch):
    scan.app_map = {
        "routes": [
            {"method": "GET", "path": "/api/tasks/:id", "file": "routes/tasks.js"},
            {"method": "GET", "path": "/api/stats", "file": "routes/stats.js"},
            {"method": "POST", "path": "/api/tasks", "file": "routes/tasks.js"},
        ]
    }
    scan.save()
    ctx = SimpleNamespace(scan_id=scan.pk)
    codes = {"/api/tasks/1": 200, "/api/stats": 500, "/": 200}
    monkeypatch.setattr(
        rt, "_http", lambda base, method, path, headers, data: {"status": codes[path]}
    )

    ok = testing._generated_smoke_test(ctx, fake_run(tmp_path, ["routes/tasks.js"]), ".")
    assert ok["passed"] is True  # the 500 is in a file the fix did not touch: a warning
    assert ok["summary"]["warnings"] == ["GET /api/stats as anonymous → 500"]
    assert ok["generated"] and "POST" not in ok["output"]

    codes["/api/tasks/1"] = 502
    broken = testing._generated_smoke_test(ctx, fake_run(tmp_path, ["routes/tasks.js"]), ".")
    assert broken["passed"] is False
    assert broken["summary"]["broken"] == ["GET /api/tasks/1 as anonymous → 502"]
