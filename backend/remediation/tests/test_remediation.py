"""Remediation (Feature 8) and Test/Verification (Feature 9) without Docker."""

import shutil
import subprocess
from pathlib import Path

import pytest
from django.utils import timezone

from agents.definitions import heuristic_fixes
from agents.models import AgentTask, TaskType
from remediation.models import Patch, TestRun
from sandbox import lifecycle
from sandbox.tests.test_sandbox_unit import fake_orders_app
from scans.workspace import patched_dir, repo_dir
from tools.executor import execute_tool
from tools.impl import runtime

pytestmark = pytest.mark.django_db
BENCH = Path("/benchmarks")


def git_repo(root: Path) -> None:
    for args in (
        ["init", "-q"],
        ["add", "-A"],
        ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "base"],
    ):
        subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


@pytest.fixture
def repo(scan, finding):
    root = repo_dir(scan.pk)
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.js").write_text(
        'app.get("/api/orders/:id", requireAuth, (req, res) => {\n'
        "  const order = db.findOrder(Number(req.params.id));\n"
        '  if (!order) return res.status(404).json({ error: "order not found" });\n'
        "  res.json(order);\n"
        "});\n"
    )
    (root / "package.json").write_text('{"name": "x", "scripts": {"test": "node --test"}}')
    git_repo(root)
    finding.file_path, finding.start_line, finding.route = "src/app.js", 1, "/api/orders/:id"
    finding.save()
    return root


def task_for(scan, finding, task_type=TaskType.GENERATE_PATCH, **input):
    return AgentTask.objects.create(
        scan=scan, finding=finding, type=task_type, queue="q", attempt=1, input=input
    )


OWNERSHIP = (
    '  if (order.userId !== req.user.id) return res.status(403).json({ error: "forbidden" });'
)


def patch_args(find, replace, path="src/app.js"):
    return {"edits": [{"path": path, "find": find, "replace": replace}], "rationale": "fix"}


# --- create_patch / apply / diff --------------------------------------------------------------


def test_create_patch_produces_git_diff(scan, finding, repo):
    line = '  if (!order) return res.status(404).json({ error: "order not found" });'
    result = execute_tool(
        "create_patch",
        patch_args(line, f"{line}\n{OWNERSHIP}"),
        caller="remediation",
        agent_task=task_for(scan, finding),
    )
    assert result.ok, result.error
    patch = Patch.objects.get()
    assert patch.version == 1 and patch.files_changed == ["src/app.js"]
    assert f"+{OWNERSHIP}" in patch.diff
    assert "order.userId" not in (repo / "src" / "app.js").read_text()  # original untouched


@pytest.mark.parametrize(
    ("arguments", "status"),
    [
        (patch_args("does not exist", "x"), "failed"),
        (patch_args("res", "x"), "failed"),  # matches more than once
        (patch_args("x", "y", path="../outside.js"), "denied"),
        (patch_args("x", "y", path="node_modules/a/index.js"), "denied"),
        (patch_args("x", "y", path=".git/config"), "denied"),
        ({"edits": [], "rationale": "nothing"}, "denied"),
    ],
)
def test_create_patch_rejects_bad_edits(scan, finding, repo, arguments, status):
    result = execute_tool(
        "create_patch", arguments, caller="remediation", agent_task=task_for(scan, finding)
    )
    assert result.status == status
    assert not Patch.objects.exists()


def test_create_patch_can_add_a_file(scan, finding, repo):
    arguments = {
        "edits": [{"path": ".env.example", "find": None, "replace": "TOKEN=\n"}],
        "rationale": "document env",
    }
    result = execute_tool(
        "create_patch", arguments, caller="remediation", agent_task=task_for(scan, finding)
    )
    assert result.ok and "+TOKEN=" in result.output["diff"]


def test_only_remediation_creates_patches(scan, finding, repo):
    for caller in ["investigation", "validation", "test_verification", "system"]:
        result = execute_tool(
            "create_patch", patch_args("a", "b"), caller=caller, agent_task=task_for(scan, finding)
        )
        assert result.status == "denied"


def test_apply_patch_to_isolated_copy_and_diff(scan, finding, repo):
    line = '  if (!order) return res.status(404).json({ error: "order not found" });'
    created = execute_tool(
        "create_patch",
        patch_args(line, f"{line}\n{OWNERSHIP}"),
        caller="remediation",
        agent_task=task_for(scan, finding),
    )
    patch_id = created.output["patch_id"]
    test_task = task_for(scan, finding, TaskType.RUN_TESTS, patch_id=patch_id)
    assert execute_tool(
        "apply_patch_to_workspace",
        {"patch_id": patch_id},
        caller="test_verification",
        agent_task=test_task,
    ).ok
    assert "order.userId" in (patched_dir(scan.pk, patch_id) / "src" / "app.js").read_text()
    assert "order.userId" not in (repo / "src" / "app.js").read_text()
    diff = execute_tool(
        "generate_diff", {"patch_id": patch_id}, caller="test_verification", agent_task=test_task
    )
    assert diff.output["source"] == "patched_workspace" and OWNERSHIP in diff.output["diff"]
    assert Patch.objects.get().status == "applied"


# --- heuristic fixes on the benchmark code ----------------------------------------------------


def bench_copy(scan, app):
    if not (BENCH / app).is_dir():
        pytest.skip("benchmarks are not mounted")
    root = repo_dir(scan.pk)
    shutil.copytree(BENCH / app, root, ignore=shutil.ignore_patterns("node_modules"))
    return root


def apply(root, suggestion):
    for edit in suggestion["edits"]:
        path = root / edit["path"]
        if edit["find"] is None:
            path.write_text(edit["replace"])
        else:
            text = path.read_text()
            assert text.count(edit["find"]) == 1, edit["find"]
            path.write_text(text.replace(edit["find"], edit["replace"]))


def test_heuristic_ownership_check(scan, finding):
    root = bench_copy(scan, "orders-idor")
    finding.file_path, finding.start_line, finding.route = "src/app.js", 27, "/api/orders/:id"
    suggestion = heuristic_fixes.suggest(finding, root)
    apply(root, suggestion)
    assert (
        "if (order.userId !== req.user.id) return res.status(403)"
        in (root / "src" / "app.js").read_text()
    )


def test_heuristic_role_middleware(scan, finding):
    root = bench_copy(scan, "admin-portal")
    finding.file_path, finding.start_line, finding.route = "src/app.js", 43, "/api/admin/users"
    finding.http_method = "GET"
    apply(root, heuristic_fixes.suggest(finding, root))
    assert (
        'app.get("/api/admin/users", requireLogin, requireAdmin,'
        in (root / "src" / "app.js").read_text()
    )


def test_heuristic_parameterised_query(scan, finding):
    root = bench_copy(scan, "notes-sqli")
    finding.category, finding.file_path, finding.start_line = "injection", "src/app.js", 30
    apply(root, heuristic_fixes.suggest(finding, root))
    code = (root / "src" / "app.js").read_text()
    assert (
        '"SELECT id, title, body FROM notes WHERE user_id = ? AND title LIKE ? ORDER BY id"' in code
    )
    assert "const params = [req.user.id, `%${q}%`];" in code
    assert "db.prepare(sql).all(...params)" in code


def test_heuristic_secret_to_env(scan, finding):
    root = bench_copy(scan, "orders-idor")
    finding.category, finding.file_path, finding.start_line = "exposed_secret", "src/config.js", 5
    apply(root, heuristic_fixes.suggest(finding, root))
    code = (root / "src" / "config.js").read_text()
    assert "process.env.SESSION_SIGNING_SECRET" in code and "q9F2vT7" not in code


def test_heuristic_secret_in_json(scan, finding):
    root = bench_copy(scan, "admin-portal")
    finding.category, finding.file_path, finding.start_line = (
        "exposed_secret",
        "config/mail.json",
        4,
    )
    apply(root, heuristic_fixes.suggest(finding, root))
    assert '"smtpPassword": ""' in (root / "config" / "mail.json").read_text()
    assert "SMTP_PASSWORD=" in (root / ".env.example").read_text()


def test_no_heuristic_for_auth_design_flaws(scan, finding):
    root = bench_copy(scan, "notes-sqli")
    finding.category, finding.file_path, finding.start_line = "auth_weakness", "src/session.js", 13
    assert heuristic_fixes.suggest(finding, root) is None


# --- Remediation Agent + Test/Verification with a fake sandbox --------------------------------


@pytest.fixture
def fake_sandbox(monkeypatch, scan):
    state = {"tests_exit": 0, "patched_apps": 0}
    scan.project.scan_settings = {
        "test_accounts": {
            "users": [{"username": "alice", "password": "a"}, {"username": "bob", "password": "b"}]
        }
    }
    scan.project.save()

    def start(run, workspace, **kwargs):
        state["fixed"] = bool(run.patch_id)
        run.status, run.started_at, run.workspace_ref = "running", timezone.now(), str(workspace)
        run.runtime = {
            "base_url": "http://sbx",
            "container": "c",
            "sessions": {},
            "snapshot": "img",
        }
        run.save()
        return run

    def destroy(run):
        run.destroyed_at, run.status = timezone.now(), "succeeded"
        run.save()
        return run

    def run_command(run, argv, **kwargs):
        ok = state["tests_exit"] == 0
        return {
            "exit_code": state["tests_exit"],
            "timed_out": False,
            "duration_ms": 5,
            "output": f"# tests 6\n# pass {6 if ok else 5}\n# fail {0 if ok else 1}\n",
        }

    monkeypatch.setattr(lifecycle, "start", start)
    monkeypatch.setattr(lifecycle, "destroy", destroy)
    monkeypatch.setattr(lifecycle, "run_command", run_command)
    monkeypatch.setattr(runtime, "_http", lambda *a: fake_orders_app(state.get("fixed"))(*a))
    return state


def confirmed_validation(scan, finding):
    AgentTask.objects.create(
        scan=scan,
        finding=finding,
        type=TaskType.VALIDATE_FINDING,
        queue="q",
        status="completed",
        result={
            "output": {
                "outcome": "confirmed",
                "observed": {"status": 200},
                "regression_check": {
                    "login_as": "alice",
                    "method": "GET",
                    "path": "/api/orders/201",
                    "vulnerable_if": {"status": [200], "body_contains": "Noise-cancelling"},
                },
            }
        },
    )


def full_fix(scan, finding):
    from agents.definitions.remediation import generate_patch
    from agents.definitions.test_verification import record_verification, run_tests

    patch_result = generate_patch(task_for(scan, finding))
    patch_id = patch_result.output["patch_id"]
    tests = run_tests(task_for(scan, finding, TaskType.RUN_TESTS, patch_id=patch_id))
    return record_verification(
        task_for(scan, finding, TaskType.RECORD_VERIFICATION, **tests.output)
    )


def test_fix_is_verified_when_exploit_blocked_and_tests_pass(scan, finding, repo, fake_sandbox):
    confirmed_validation(scan, finding)
    verdict = full_fix(scan, finding)
    assert verdict.output["fixed"] is True
    assert verdict.output["exploit"] == {"before": 200, "after": 403}
    patch = Patch.objects.get()
    assert patch.status == "tested_ok" and OWNERSHIP.strip() in patch.diff
    kinds = dict(TestRun.objects.values_list("kind", "passed"))
    # no integration tests in the project: VibeShield's generated smoke test runs (D-050)
    assert kinds == {"unit": True, "integration": True, "security_regression": True}
    assert TestRun.objects.get(kind="integration").summary["generated"] is True
    after = finding.evidence.get(kind="test_output", content__phase="after_fix")
    assert after.supports == "for" and after.content["exploit_status"] == {
        "before": 200,
        "after": 403,
    }


def test_failing_tests_mean_not_fixed(scan, finding, repo, fake_sandbox):
    confirmed_validation(scan, finding)
    fake_sandbox["tests_exit"] = 1
    verdict = full_fix(scan, finding)
    assert verdict.output["fixed"] is False
    assert "existing tests failed after the patch" in verdict.output["reasons"]
    assert Patch.objects.get().status == "tested_failed"


def test_patch_that_does_not_block_the_exploit_is_not_fixed(
    scan, finding, repo, fake_sandbox, monkeypatch
):
    confirmed_validation(scan, finding)
    monkeypatch.setattr(runtime, "_http", lambda *a: fake_orders_app(False)(*a))  # still open
    verdict = full_fix(scan, finding)
    assert (
        verdict.output["fixed"] is False and "the exploit still works" in verdict.output["reasons"]
    )


def test_heuristic_ownership_check_for_session_apps(scan, finding):
    root = bench_copy(scan, "invoices-pg")
    text = (root / "src" / "app.ts").read_text()
    line = next(n for n, row in enumerate(text.splitlines(), 1) if '"/api/invoices/:id"' in row)
    finding.file_path, finding.start_line, finding.route = "src/app.ts", line, "/api/invoices/:id"
    apply(root, heuristic_fixes.suggest(finding, root))
    assert (
        "if (invoice.owner_id !== req.session.userId) return res.status(403)"
        in (root / "src" / "app.ts").read_text()
    )


def test_heuristic_secret_fix_for_typescript_session(scan, finding):
    root = bench_copy(scan, "invoices-pg")
    text = (root / "src" / "app.ts").read_text()
    line = next(n for n, row in enumerate(text.splitlines(), 1) if "secret:" in row)
    finding.category, finding.file_path, finding.start_line = "exposed_secret", "src/app.ts", line
    apply(root, heuristic_fixes.suggest(finding, root))
    assert "secret: process.env.SESSION_SECRET!," in (root / "src" / "app.ts").read_text()


def test_patched_sandbox_gets_test_values_for_new_env_vars():
    from tools.impl.runtime import with_patch_env

    diff = (
        "+    secret: process.env.SESSION_SECRET!,\n-    old\n+ const k = process.env['API_KEY'];\n"
    )
    cfg = with_patch_env({"env": {"API_KEY": "owner-value"}}, diff)
    assert cfg["env"]["API_KEY"] == "owner-value"
    assert cfg["env"]["SESSION_SECRET"].startswith("vibeshield-test-")


def test_heuristic_react_xss_fix(scan, finding):
    root = bench_copy(scan, "fullstack-notes")
    text = (root / "frontend" / "src" / "App.jsx").read_text()
    line = next(n for n, row in enumerate(text.splitlines(), 1) if "dangerouslySetInnerHTML" in row)
    finding.category, finding.file_path, finding.start_line = (
        "injection",
        "frontend/src/App.jsx",
        line,
    )
    apply(root, heuristic_fixes.suggest(finding, root))
    fixed = (root / "frontend" / "src" / "App.jsx").read_text()
    assert '<div className="note-body">{selected.body}</div>' in fixed
    assert "dangerouslySetInnerHTML" not in fixed
