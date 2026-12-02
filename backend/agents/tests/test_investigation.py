"""Investigation Agent (Feature 6) on the orders-idor benchmark (mock LLM)."""

import shutil
from pathlib import Path

import pytest

from agents.definitions.investigation import investigate_finding
from agents.models import AgentTask, TaskType
from agents.tests.test_mapper_analyzer import prepared, run_until_analysis, task_of
from tools.models import ToolExecution
from vibeshield.llm.mock import clear_scripts, respond, set_script

pytestmark = [
    pytest.mark.django_db,
    pytest.mark.skipif(shutil.which("semgrep") is None, reason="scanners not installed"),
]


@pytest.fixture(autouse=True)
def _setup(settings):
    if not Path("/benchmarks").is_dir():
        pytest.skip("benchmarks are not mounted")
    settings.BENCHMARKS_ROOT = Path("/benchmarks")
    settings.OSV_DOWNLOAD_DB = False
    yield
    clear_scripts()


@pytest.fixture
def idor(scan):
    prepared(scan, "orders-idor")
    run_until_analysis(scan)
    return scan.findings.get(category="broken_access_control")


def investigation_task(finding):
    return AgentTask.objects.create(
        scan=finding.scan,
        finding=finding,
        type=TaskType.INVESTIGATE_FINDING,
        queue="investigation_queue",
        attempt=1,
    )


def test_code_index_built_during_preparation(scan):
    prepared(scan, "orders-idor")
    assert scan.code_chunks.filter(file_path="src/app.js").exists()


def test_investigation_supports_idor_with_exploit_hypothesis(idor):
    task = investigation_task(idor)
    result = investigate_finding(task)
    assert result.output["verdict"] == "supported"
    hypothesis = result.output["exploit_hypothesis"]
    assert hypothesis["path"] == "/api/orders/:id" and hypothesis["method"] == "GET"
    assert hypothesis["fixed_signal"] == "403 or 404"
    snippet = idor.evidence.get(kind="code_snippet")
    assert "req.params.id" in snippet.content["content"]
    tools_used = set(
        ToolExecution.objects.filter(agent_task=task).values_list("tool_name", flat=True)
    )
    assert tools_used == {"read_file", "search_code"}


def test_llm_can_read_more_code_and_refute(idor):
    def script(system, messages, tools, context):
        if context["iteration"] == 1:
            return respond(tool_calls=[("read_file", {"path": "src/auth.js"})])
        assert "sessions.get(token)" in messages[-1]["results"][0].content
        return respond(
            tool_calls=[
                (
                    "submit_result",
                    {
                        "status": "succeeded",
                        "confidence": 0.2,
                        "evidence": [
                            {
                                "kind": "code_snippet",
                                "supports": "against",
                                "summary": "pretend an ownership check exists in auth.js:20",
                            }
                        ],
                        "output": {"verdict": "refuted", "summary": "protected elsewhere"},
                    },
                )
            ]
        )

    set_script("investigation", script)
    result = investigate_finding(investigation_task(idor))
    idor.refresh_from_db()
    assert result.output["verdict"] == "refuted" and idor.confidence == 0.2


def test_invalid_verdict_is_rejected_until_valid(idor):
    set_script(
        "investigation",
        [
            respond(
                tool_calls=[
                    (
                        "submit_result",
                        {
                            "status": "succeeded",
                            "confidence": 0.9,
                            "output": {"verdict": "definitely"},
                        },
                    )
                ]
            ),
            respond(
                tool_calls=[
                    (
                        "submit_result",
                        {
                            "status": "succeeded",
                            "confidence": 0.9,
                            "output": {"verdict": "supported"},
                        },
                    )
                ]
            ),
        ],
    )
    assert investigate_finding(investigation_task(idor)).output["verdict"] == "supported"


def test_investigation_cannot_use_runtime_tools(idor):
    set_script(
        "investigation",
        [
            respond(tool_calls=[("send_http_request", {"url": "http://evil.example"})]),
            respond(
                tool_calls=[
                    (
                        "submit_result",
                        {
                            "status": "inconclusive",
                            "confidence": 0.5,
                            "output": {"verdict": "inconclusive"},
                        },
                    )
                ]
            ),
        ],
    )
    task = investigation_task(idor)
    investigate_finding(task)
    assert ToolExecution.objects.get(agent_task=task, tool_name="send_http_request").status == (
        "denied"
    )


def test_investigation_falls_back_when_the_model_fails(idor):
    set_script("investigation", lambda *a: respond("no result"))
    result = investigate_finding(investigation_task(idor))
    assert result.status == "inconclusive"
    assert result.output["verdict"] == "supported"  # deterministic investigation
    assert "deterministic investigation used" in result.evidence[0].summary


def test_secret_finding_hypothesis_is_none(scan):
    prepared(scan, "orders-idor")
    run_until_analysis(scan)
    secret = scan.findings.get(category="exposed_secret")
    result = investigate_finding(investigation_task(secret))
    assert result.output["verdict"] == "supported" and result.output["exploit_hypothesis"] is None


def test_task_of_helper_still_works(scan):
    assert task_of(scan, TaskType.MAP_APPLICATION).attempt == 1
