"""D-047: indirect dependency overrides, apps with no login, and "manual fix needed"."""

import json
from types import SimpleNamespace

import pytest

from agents.definitions.heuristic_fixes import fix_transitive_dependency
from agents.definitions.security_analyzer import merge_unauthenticated
from sandbox import playbooks

PKG = '{\n  "name": "api",\n  "dependencies": {\n    "express": "^4.19.2"\n  }\n}\n'


@pytest.mark.parametrize(
    ("lockfile", "path"),
    [
        ("package-lock.json", ["overrides", "qs"]),
        ("yarn.lock", ["resolutions", "qs"]),
        ("pnpm-lock.yaml", ["pnpm", "overrides", "qs"]),
    ],
)
def test_indirect_dependency_gets_an_override(tmp_path, lockfile, path):
    (tmp_path / "backend").mkdir()
    (tmp_path / "backend" / "package.json").write_text(PKG)
    (tmp_path / "backend" / lockfile).write_text("")
    fix = fix_transitive_dependency(tmp_path, "backend/package.json", PKG, "qs", "6.14.1", {})
    (edit,) = fix["edits"]
    assert edit["find"] == PKG and edit["path"] == "backend/package.json"
    data = json.loads(edit["replace"])
    value = data
    for key in path:
        value = value[key]
    assert value == "^6.14.1"
    assert data["dependencies"] == {"express": "^4.19.2"}  # untouched
    assert edit["replace"].endswith("}\n") and '\n  "name"' in edit["replace"]  # same style


def test_existing_nested_override_is_left_alone(tmp_path):
    pkg = json.dumps({"overrides": {"qs": {".": "6.0.0"}}})
    assert fix_transitive_dependency(tmp_path, "package.json", pkg, "qs", "6.14.1", {}) is None


def app_map(auth_route=False):
    routes = [
        {
            "method": "GET",
            "path": "/tasks/:id",
            "file": "backend/routes/tasks.js",
            "auth_guarded": False,
        },
        {
            "method": "DELETE",
            "path": "/tasks/:id",
            "file": "backend/routes/tasks.js",
            "auth_guarded": False,
        },
    ]
    if auth_route:
        routes.append({"method": "POST", "path": "/api/login", "file": "backend/routes/a.js"})
    apps = [{"path": "backend", "role": "backend", "runtime": "node", "framework": "express"}]
    return {"routes": routes, "framework": {"apps": apps}}


def idor(route, method):
    return {
        "category": "broken_access_control",
        "rule_id": "vibeshield.express.idor-x",
        "file": "backend/routes/tasks.js",
        "route": route,
        "http_method": method,
        "title": "idor missing ownership check",
        "message": "m",
        "cwe": "CWE-639",
        "severity": "high",
        "fingerprint": method,
    }


def test_app_without_any_login_reports_one_missing_authentication(tmp_path):
    (tmp_path / "backend").mkdir()
    (tmp_path / "backend" / "package.json").write_text(
        json.dumps({"dependencies": {"express": "4", "mongoose": "8"}})
    )
    other = {"category": "vulnerable_dependency", "rule_id": "osv", "file": "backend/x"}
    result = merge_unauthenticated(
        [idor("/tasks/:id", "GET"), idor("/tasks/:id", "DELETE"), other], app_map(), tmp_path
    )
    assert len(result) == 2 and result[1] is other
    merged = result[0]
    assert merged["cwe"] == "CWE-306" and merged["title"].startswith("no login")
    assert "GET /tasks/:id, DELETE /tasks/:id" in merged["message"]


def test_app_with_login_keeps_its_ownership_findings(tmp_path):
    (tmp_path / "backend").mkdir()
    (tmp_path / "backend" / "package.json").write_text(json.dumps({"dependencies": {}}))
    candidates = [idor("/tasks/:id", "GET"), idor("/tasks/:id", "DELETE")]
    assert merge_unauthenticated(candidates, app_map(auth_route=True), tmp_path) == candidates
    (tmp_path / "backend" / "package.json").write_text(
        json.dumps({"dependencies": {"jsonwebtoken": "9"}})
    )
    assert merge_unauthenticated(candidates, app_map(), tmp_path) == candidates


class FakeDriver:
    def __init__(self, protected=False):
        self.protected = protected
        self.calls = []

    def request(self, method, path, *, as_user=None, headers=None, json_body=None):
        self.calls.append((method, path, as_user))
        if self.protected:
            return {"status": 401, "body": "{}"}
        if path == "/tasks":
            return {"status": 200, "body": json.dumps([{"_id": "abc123", "title": "Pay rent"}])}
        if path == "/tasks/abc123":
            return {"status": 200, "body": json.dumps({"_id": "abc123", "title": "Pay rent"})}
        return {"status": 404, "body": "{}"}


def test_no_login_playbook_reads_a_record_anonymously():
    driver = FakeDriver()
    outcome = playbooks.unauthenticated(driver, "/tasks/:id")
    assert outcome.outcome == "confirmed"
    assert outcome.regression_check["path"] == "/tasks/abc123"
    assert outcome.regression_check["login_as"] is None
    assert all(user is None for _, _, user in driver.calls)
    assert playbooks.unauthenticated(FakeDriver(protected=True), "/tasks/:id").outcome in {
        "not_reproduced",
        "not_validatable",
    }


def test_guidance_for_missing_authentication_is_concrete():
    from agents.definitions.fix_guidance import as_text, guidance

    finding = SimpleNamespace(
        cwe_id="CWE-306",
        category="broken_access_control",
        file_path="backend/routes/tasks.js",
        start_line=193,
        route="/tasks/:id",
        http_method="GET",
        scan=SimpleNamespace(app_map=app_map()),
    )
    advice = guidance(finding)
    assert "no login" in advice["summary"] and len(advice["steps"]) >= 3
    assert "requireLogin" in as_text(advice)


def test_dependencies_of_one_lockfile_become_one_finding():
    from agents.definitions.security_analyzer import merge_dependencies

    def dep(name, file, rec="9.9.9", sev="medium"):
        return {
            "category": "vulnerable_dependency",
            "file": file,
            "severity": sev,
            "fingerprint": name + file,
            "title": f"Vulnerable dependency {name}",
            "extra": {"package": name, "version": "1.0.0", "recommended_version": rec},
        }

    other = {"category": "injection", "file": "app.js", "fingerprint": "x"}
    result = merge_dependencies(
        [
            dep("qs", "backend/package-lock.json"),
            other,
            dep("ms", "backend/package-lock.json", sev="high"),
            dep("vite", "frontend/package-lock.json"),
        ]
    )
    assert len(result) == 3 and result[1] is other
    grouped = result[0]
    assert grouped["title"] == "2 vulnerable dependencies in backend/package-lock.json"
    assert [p["package"] for p in grouped["extra"]["packages"]] == ["qs", "ms"]
    assert grouped["severity"] == "high" and grouped["cwe"] == "CWE-1395"
    assert result[2]["extra"]["package"] == "vite"  # a single package stays as it was


def test_one_edit_upgrades_direct_and_indirect_packages(tmp_path, monkeypatch):
    from agents.definitions import heuristic_fixes
    from findings import dependencies

    (tmp_path / "backend").mkdir()
    (tmp_path / "backend" / "package.json").write_text(PKG)
    (tmp_path / "backend" / "package-lock.json").write_text("{}")
    entries = [
        {"package": "express", "recommended_version": "4.21.2"},
        {"package": "qs", "recommended_version": "6.14.1"},
        {"package": "nofix", "recommended_version": None},
    ]
    monkeypatch.setattr(dependencies, "finding_entries", lambda finding: entries)
    finding = SimpleNamespace(file_path="backend/package-lock.json")
    fix = heuristic_fixes.fix_dependency(finding, tmp_path)
    (edit,) = fix["edits"]
    data = json.loads(edit["replace"])
    assert data["dependencies"]["express"] == "^4.21.2"
    assert data["overrides"] == {"qs": "^6.14.1"}
    assert "nofix" not in edit["replace"]


def test_requirements_get_all_upgrades_in_one_edit(tmp_path):
    from agents.definitions.python_fixes import fix_requirements_all

    (tmp_path / "requirements.txt").write_text("fastapi==0.115.6\nPyYAML==5.3.1\n")
    finding = SimpleNamespace(file_path="requirements.txt")
    fix = fix_requirements_all(
        finding,
        tmp_path,
        [
            {"package": "pyyaml", "recommended_version": "5.4"},
            {"package": "starlette", "recommended_version": "0.47.2"},
        ],
    )
    assert fix["edits"][0]["replace"] == "fastapi==0.115.6\nPyYAML==5.4\nstarlette>=0.47.2\n"
