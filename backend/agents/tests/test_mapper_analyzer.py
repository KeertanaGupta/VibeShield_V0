"""Mapper Agent (Feature 3) and Security Analyzer Agent (Feature 5) on benchmark apps.

Uses the mock LLM provider (default scripts = deterministic heuristics; tests override them).
"""

import shutil
from pathlib import Path

import pytest
from django.utils import timezone

from agents.definitions.mapper import map_application
from agents.definitions.security_analyzer import analyze_findings
from agents.definitions.static_scans import run_static_scans
from agents.models import AgentRun, AgentTask, TaskType
from findings.models import Evidence
from integrations.prepare import prepare_repository
from vibeshield.llm.mock import clear_scripts, respond, set_script

pytestmark = [
    pytest.mark.django_db,
    pytest.mark.skipif(shutil.which("semgrep") is None, reason="scanners not installed"),
]
BENCHMARKS = Path("/benchmarks")


@pytest.fixture(autouse=True)
def _setup(settings):
    if not BENCHMARKS.is_dir():
        pytest.skip("benchmarks are not mounted")
    settings.BENCHMARKS_ROOT = BENCHMARKS
    settings.OSV_DOWNLOAD_DB = False
    yield
    clear_scripts()


def task_of(scan, task_type, **input):
    return AgentTask.objects.create(
        scan=scan, type=task_type, queue="scan_queue", attempt=1, input=input
    )


def prepared(scan, app):
    repo = scan.repository
    repo.provider, repo.owner, repo.name = "local", "benchmarks", app
    repo.authorized_at = timezone.now()
    repo.save()
    prepare_repository(task_of(scan, TaskType.PREPARE_REPOSITORY))
    return scan


def run_until_analysis(scan):
    map_application(task_of(scan, TaskType.MAP_APPLICATION))
    static = task_of(scan, TaskType.RUN_STATIC_SCANS)
    static.result = run_static_scans(static).model_dump(mode="json")
    static.save()
    analysis = task_of(scan, TaskType.ANALYZE_FINDINGS, static_scan_task_id=static.pk)
    return analyze_findings(analysis)


def test_mapper_stores_app_map(scan):
    prepared(scan, "orders-idor")
    result = map_application(task_of(scan, TaskType.MAP_APPLICATION))
    scan.refresh_from_db()
    app_map = scan.app_map
    assert result.output["framework"] == "express" and result.output["routes"] == 6
    assert app_map["auth"]["middleware"] == ["requireAuth"]
    assert "GET /api/orders/:id" in app_map["sensitive_routes"]
    run = AgentRun.objects.get(task__type=TaskType.MAP_APPLICATION)
    assert run.status == "succeeded" and run.llm_provider == "mock"


def test_mapper_falls_back_to_heuristics_when_llm_fails(scan):
    prepared(scan, "orders-idor")
    set_script("mapper", lambda *a: respond("I will not finish"))  # never submits
    result = map_application(task_of(scan, TaskType.MAP_APPLICATION))
    scan.refresh_from_db()
    assert result.status == "inconclusive"
    assert scan.app_map["routes"] and scan.app_map["notes"] == "heuristic map"


def test_analyzer_creates_findings_with_routes_and_taxonomy(scan):
    prepared(scan, "orders-idor")
    result = run_until_analysis(scan)
    findings = {f.category: f for f in scan.findings.all()}
    assert set(findings) == {"broken_access_control", "exposed_secret", "vulnerable_dependency"}
    idor = findings["broken_access_control"]
    assert (idor.route, idor.http_method, idor.cwe_id, idor.owasp_category) == (
        "/api/orders/:id",
        "GET",
        "CWE-639",
        "A01:2021",
    )
    assert idor.status == "candidate" and idor.source == "semgrep" and idor.fingerprint
    assert findings["vulnerable_dependency"].owasp_category == "A06:2021"
    assert findings["exposed_secret"].cwe_id == "CWE-798"
    assert Evidence.objects.filter(finding=idor, kind="scanner_output").exists()
    assert len(result.output["created_findings"]) == 3


def test_analyzer_honours_keep_false_and_validates_additions(scan):
    prepared(scan, "notes-sqli")

    def script(system, messages, tools, context):
        from agents.definitions.common import read_data_block

        candidates = read_data_block(messages)["candidates"]
        assessments = [
            {
                "index": c["index"],
                "keep": c["rule_id"].endswith("string-built-query"),
                "severity": "critical",
                "confidence": 0.9,
                "title": "SQL injection in search",
                "rationale": "q is concatenated into SQL at src/app.js:30",
            }
            for c in candidates
        ]
        additional = [
            {
                "category": "auth_weakness",
                "title": "Plaintext passwords",
                "file": "src/db.js",
                "start_line": 7,
                "severity": "medium",
                "confidence": 0.95,
                "cwe": "CWE-256",
                "rationale": "passwords stored in clear text",
            },
            {
                "category": "injection",
                "title": "Invented",
                "file": "src/nope.js",
                "start_line": 1,
                "rationale": "does not exist",
            },
        ]
        return respond(
            tool_calls=[
                (
                    "submit_result",
                    {
                        "status": "succeeded",
                        "confidence": 0.8,
                        "output": {"assessments": assessments, "additional": additional},
                    },
                )
            ]
        )

    set_script("security_analyzer", script)
    result = run_until_analysis(scan)
    titles = sorted(scan.findings.values_list("title", "source", "confidence"))
    assert titles == [
        ("Plaintext passwords", "llm", 0.7),
        ("SQL injection in search", "semgrep", 0.9),
    ]
    assert [d["rule"].rsplit(".", 1)[-1] for d in result.output["dropped"]] == [
        "unsigned-base64-token"
    ]


def test_analyzer_is_idempotent_per_fingerprint(scan):
    prepared(scan, "admin-portal")
    run_until_analysis(scan)
    first = scan.findings.count()
    run_until_analysis(scan)  # retried task must not duplicate findings
    assert scan.findings.count() == first == 2
