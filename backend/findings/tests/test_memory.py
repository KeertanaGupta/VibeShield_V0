"""AI security memory (Feature 19, D-037)."""

import subprocess

import pytest
from rest_framework.test import APIClient

from findings.memory import BEGIN, END, merge, remember, render_block, rules_for, write_rules_files
from findings.models import Evidence, Finding, SecurityRule

pytestmark = pytest.mark.django_db


@pytest.fixture
def idor(finding):
    finding.file_path, finding.start_line = "src/app.js", 27
    finding.route, finding.http_method = "/api/orders/:id", "GET"
    finding.save()
    return finding


def test_rules_are_project_specific(idor, scan):
    rule = rules_for(idor)[0]
    assert rule["key"] == "broken_access_control:CWE-639:ownership"
    assert "req.user" in rule["rule"] and "GET /api/orders/:id" in rule["example"]

    scan.app_map = {
        "routes": [
            {
                "method": "GET",
                "path": "/api/admin/users",
                "middlewares": ["requireLogin", "requireAdmin"],
            }
        ]
    }
    scan.save()
    admin = Finding.objects.create(
        scan=scan,
        category="broken_access_control",
        title="admin",
        severity="high",
        source="semgrep",
        cwe_id="CWE-862",
        route="/api/admin/users",
        http_method="GET",
        file_path="src/app.js",
        start_line=43,
    )
    assert "`requireAdmin`" in rules_for(admin)[0]["rule"]
    assert "/api/admin" in rules_for(admin)[0]["rule"]


def test_dependency_rule_names_package_and_version(scan):
    dep = Finding.objects.create(
        scan=scan,
        category="vulnerable_dependency",
        title="lodash",
        severity="high",
        source="osv",
        cwe_id="CWE-1321",
        file_path="package-lock.json",
    )
    Evidence.objects.create(
        finding=dep,
        kind="scanner_output",
        content={"extra": {"package": "lodash", "recommended_version": "4.17.21"}},
    )
    rule = rules_for(dep)[0]
    assert rule["key"] == "vulnerable_dependency:lodash"
    assert "`lodash` at version 4.17.21 or later" in rule["rule"]


def test_remember_is_idempotent(idor):
    remember(idor)
    remember(idor)
    assert SecurityRule.objects.count() == 1
    assert SecurityRule.objects.get().project == idor.scan.project


def test_merge_creates_appends_and_replaces_only_the_block():
    block_v1 = f"{BEGIN}\nrule one\n{END}"
    block_v2 = f"{BEGIN}\nrule one\nrule two\n{END}"
    assert merge(None, block_v1) == block_v1 + "\n"
    user = "# My project rules\nUse tabs.\n"
    appended = merge(user, block_v1)
    assert appended.startswith(user) and appended.endswith(block_v1 + "\n")
    surrounded = "Intro.\n" + block_v1 + "\nOutro stays.\n"
    replaced = merge(surrounded, block_v2)
    assert replaced == "Intro.\n" + block_v2 + "\nOutro stays.\n"
    assert merge(replaced, block_v2) == replaced  # stable


def test_write_rules_files(idor, tmp_path):
    remember(idor)
    (tmp_path / "CLAUDE.md").write_text("# Team notes\nKeep PRs small.\n")
    changed = write_rules_files(idor.scan.project, tmp_path)
    assert sorted(changed) == sorted(
        [".cursorrules", "CLAUDE.md", "AGENTS.md", ".github/copilot-instructions.md"]
    )
    claude = (tmp_path / "CLAUDE.md").read_text()
    assert claude.startswith("# Team notes\nKeep PRs small.\n")
    assert BEGIN in claude and "Check ownership on every record loaded by id" in claude
    assert write_rules_files(idor.scan.project, tmp_path) == []  # nothing changes twice


def test_no_rules_no_files(project, tmp_path):
    assert write_rules_files(project, tmp_path) == []
    assert not (tmp_path / "AGENTS.md").exists()


def test_rendered_block_lists_rules(idor):
    rules = remember(idor)
    block = render_block(rules)
    assert block.startswith(BEGIN) and block.endswith(END)
    assert "1. **Check ownership on every record loaded by id** (CWE-639)" in block


def test_rules_reach_the_exported_patch(idor, scan, user, monkeypatch):
    from agents import orchestrator
    from agents.models import AgentTask, TaskType
    from integrations.pull_request import create_pull_request
    from remediation.models import Patch
    from scans.workspace import patched_dir

    monkeypatch.setattr(orchestrator, "_enqueue", lambda task, countdown=0: None)
    for state in ("running", "awaiting_review"):
        orchestrator.transition(scan, state, reason="setup")
    for state in ("investigating", "validating", "confirmed", "patching", "testing", "fixed"):
        orchestrator.transition(idor, state, reason="setup")
    patch = Patch.objects.create(
        finding=idor, version=1, status="tested_ok", diff="d", files_changed=["src/app.js"]
    )
    AgentTask.objects.create(
        scan=scan, finding=idor, type=TaskType.HUMAN_REVIEW, queue="", status="waiting_approval"
    )
    workspace = patched_dir(scan.pk, patch.pk)
    (workspace / "src").mkdir(parents=True)
    (workspace / "src" / "app.js").write_text("fixed\n")
    subprocess.run(["git", "init", "-q", str(workspace)], check=True)
    repo = scan.repository
    repo.provider = "local"
    repo.save()
    remember(idor)
    orchestrator.record_review(idor, user, "approved")
    result = create_pull_request(AgentTask.objects.get(type=TaskType.CREATE_PULL_REQUEST))
    exported = open(result.output["exported_patch"]).read()
    assert "AGENTS.md" in result.output["rules_files"]
    assert ".cursorrules" in exported and BEGIN in exported


def test_security_rules_api(idor, user):
    remember(idor)
    client = APIClient()
    client.force_authenticate(user)
    body = client.get(f"/api/projects/{idor.scan.project_id}/security-rules/").json()
    assert body["rules"][0]["title"] == "Check ownership on every record loaded by id"
    assert ".cursorrules" in body["files"] and body["preview"].startswith(BEGIN)
