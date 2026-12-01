"""Static scanners (Feature 4) against the benchmark apps' ground truth.

These run the real Semgrep / gitleaks / osv-scanner binaries installed in the backend image
(offline: the OSV database comes from the scanner_cache volume).
"""

import json
import shutil
from pathlib import Path

import pytest
from django.utils import timezone

from agents.models import AgentTask, TaskType
from findings.taxonomy import classify
from integrations.prepare import prepare_repository
from tools.executor import execute_tool
from tools.models import ToolExecution

pytestmark = pytest.mark.django_db
BENCHMARKS = Path("/benchmarks")


def needs(binary):
    return pytest.mark.skipif(shutil.which(binary) is None, reason=f"{binary} not installed")


@pytest.fixture(autouse=True)
def offline_osv(settings):
    settings.BENCHMARKS_ROOT = BENCHMARKS
    settings.OSV_DOWNLOAD_DB = False
    if not (Path(settings.OSV_DB_PATH) / "osv-scalibr").exists():
        settings.OSV_DOWNLOAD_DB = True  # first run in a fresh volume


def benchmark_task(scan, app):
    if not (BENCHMARKS / app).is_dir():
        pytest.skip("benchmarks are not mounted")
    repo = scan.repository
    repo.provider, repo.owner, repo.name = "local", "benchmarks", app
    repo.authorized_at = timezone.now()
    repo.save()
    prepare_repository(
        AgentTask.objects.create(scan=scan, type=TaskType.PREPARE_REPOSITORY, queue="scan_queue")
    )
    return AgentTask.objects.create(
        scan=scan, type=TaskType.RUN_STATIC_SCANS, queue="analysis_queue"
    )


def run(task, tool, **arguments):
    result = execute_tool(tool, arguments, caller="security_analyzer", agent_task=task)
    assert result.ok, result.error
    return result.output["findings"]


def brief(findings):
    return sorted((f["rule_id"].rsplit(".", 1)[-1], f["file"], f["start_line"]) for f in findings)


@needs("semgrep")
def test_semgrep_finds_idor_only(scan):
    findings = run(benchmark_task(scan, "orders-idor"), "run_semgrep")
    assert brief(findings) == [("idor-missing-ownership-check", "src/app.js", 27)]
    finding = findings[0]
    assert (finding["category"], finding["cwe"], finding["owasp"]) == (
        "broken_access_control",
        "CWE-639",
        "A01:2021",
    )
    assert "req.params.id" in finding["snippet"]


@needs("semgrep")
def test_semgrep_finds_sqli_and_forgeable_token(scan):
    findings = run(benchmark_task(scan, "notes-sqli"), "run_semgrep")
    assert brief(findings) == [
        ("string-built-query", "src/app.js", 30),
        ("unsigned-base64-token", "src/session.js", 13),
    ]
    assert {f["cwe"] for f in findings} == {"CWE-89", "CWE-287"}


@needs("semgrep")
def test_semgrep_skips_the_protected_control_route(scan):
    findings = run(benchmark_task(scan, "admin-portal"), "run_semgrep")
    assert brief(findings) == [("admin-route-without-role-check", "src/app.js", 43)]


@needs("gitleaks")
def test_secret_scan_finds_secret_without_revealing_it(scan):
    task = benchmark_task(scan, "orders-idor")
    findings = run(task, "run_secret_scan")
    assert brief(findings) == [("vibeshield-hardcoded-credential", "src/config.js", 5)]
    secret = "q9F2vT7mLx4Rb8NwE1cZ6pYh3Kj0Ud5s"
    assert secret not in json.dumps(findings)
    stored = ToolExecution.objects.get(tool_name="run_secret_scan")
    assert secret not in json.dumps(stored.output)
    assert findings[0]["owasp"] == "A07:2021" and findings[0]["extra"]["in_working_tree"]


@needs("gitleaks")
def test_secret_scan_on_clean_app(scan):
    assert run(benchmark_task(scan, "notes-sqli"), "run_secret_scan") == []


@needs("osv-scanner")
def test_dependency_scan_reports_lodash_once(scan):
    findings = run(benchmark_task(scan, "orders-idor"), "run_dependency_scan")
    assert [f["extra"]["package"] for f in findings] == ["lodash"]
    lodash = findings[0]
    assert lodash["extra"]["version"] == "4.17.15"
    assert lodash["owasp"] == "A06:2021" and lodash["severity"] in {"high", "critical"}
    assert tuple(map(int, lodash["extra"]["recommended_version"].split("."))) >= (4, 17, 21)
    assert any(a["id"] == "GHSA-p6mc-m468-83gw" for a in lodash["extra"]["advisories"])


def test_dependency_scan_without_lockfile(scan, workspace):
    task = AgentTask.objects.create(
        scan=scan, type=TaskType.RUN_STATIC_SCANS, queue="analysis_queue"
    )
    result = execute_tool("run_dependency_scan", {}, caller="security_analyzer", agent_task=task)
    assert result.ok and result.output["findings"] == []
    assert "no lockfile" in result.output["note"]


@needs("semgrep")
@needs("gitleaks")
@needs("osv-scanner")
def test_run_static_scans_handler(scan):
    from agents.definitions.static_scans import run_static_scans

    task = benchmark_task(scan, "orders-idor")
    result = run_static_scans(task)
    categories = sorted(f["category"] for f in result.output["findings"])
    assert categories == ["broken_access_control", "exposed_secret", "vulnerable_dependency"]
    assert ToolExecution.objects.filter(agent_task=task, caller="security_analyzer").count() == 3
    assert len(result.tool_calls) == 3


@needs("semgrep")
@needs("gitleaks")
@needs("osv-scanner")
def test_enabled_categories_filter(scan):
    from agents.definitions.static_scans import run_static_scans

    scan.project.scan_settings = {"enabled_categories": ["exposed_secret"]}
    scan.project.save()
    result = run_static_scans(benchmark_task(scan, "orders-idor"))
    assert [f["category"] for f in result.output["findings"]] == ["exposed_secret"]


def test_other_agents_cannot_run_scanners(scan, workspace):
    task = AgentTask.objects.create(
        scan=scan, type=TaskType.RUN_STATIC_SCANS, queue="analysis_queue"
    )
    for caller in ["mapper", "investigation", "validation", "remediation", "test_verification"]:
        assert execute_tool("run_semgrep", {}, caller=caller, agent_task=task).status == "denied"


def test_taxonomy_classification():
    assert classify("injection", "CWE-89") == ("CWE-89", "A03:2021")
    assert classify("broken_access_control") == ("CWE-284", "A01:2021")
    assert classify("exposed_secret") == ("CWE-798", "A07:2021")
    assert classify("vulnerable_dependency", "CWE-1321") == ("CWE-1321", "A06:2021")
