"""Agent runtime loop: LLM (mock) <-> Tool Executor <-> structured result."""

import pytest
from pydantic import BaseModel

from agents.models import AgentRun, AgentTask, TaskType
from agents.runtime import SUBMIT_RESULT, AgentRunError, AgentSpec, _tool_definitions, run_agent
from agents.schemas import TaskEnvelope
from tools.models import ToolExecution
from vibeshield.llm.mock import clear_scripts, respond, set_script

pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def _clean_scripts():
    yield
    clear_scripts()


@pytest.fixture
def task(scan, finding):
    from agents.models import Agent

    return AgentTask.objects.create(
        scan=scan,
        finding=finding,
        agent=Agent.objects.get(key="investigation"),
        type=TaskType.INVESTIGATE_FINDING,
        queue="investigation_queue",
        attempt=1,
        input={"route": "/api/orders/{id}"},
        constraints={"sandbox_only": False},
    )


class InvestigationOutput(BaseModel):
    verdict: str


SPEC = AgentSpec(
    key="investigation", system_prompt="You investigate.", output_model=InvestigationOutput
)

GOOD_RESULT = {
    "status": "succeeded",
    "confidence": 0.9,
    "evidence": [{"kind": "code_snippet", "supports": "for", "summary": "no ownership check"}],
    "next_action": {"recommendation": "VALIDATE_FINDING", "reason": "needs runtime proof"},
    "output": {"verdict": "likely_vulnerable"},
}


def test_envelope_matches_design_doc_shape(task):
    envelope = TaskEnvelope.from_task(task).model_dump()
    assert envelope["task_id"] == f"T-{task.pk}"
    assert envelope["scan_id"] == f"S-{task.scan_id}"
    assert envelope["finding_id"] == f"F-{task.finding_id}"
    assert envelope["type"] == "INVESTIGATE_FINDING"
    assert envelope["agent"] == "investigation_agent"
    assert envelope["constraints"]["max_attempts"] == 3
    assert envelope["constraints"]["sandbox_only"] is False


def test_model_only_sees_whitelisted_enabled_tools(task):
    names = [t.name for t in _tool_definitions("investigation", None)]
    assert names[-1] == SUBMIT_RESULT
    assert set(names) == {
        "list_files",
        "read_file",
        "search_code",
        "inspect_git_diff",
        SUBMIT_RESULT,
    }


def test_full_loop_reads_code_then_submits(task, workspace):
    set_script(
        "investigation",
        [
            respond("Reading the route.", [("read_file", {"path": "routes/orders.js"})]),
            respond("Done.", [(SUBMIT_RESULT, GOOD_RESULT)]),
        ],
    )
    result = run_agent(task, SPEC, "Investigate the finding.")
    assert result.status == "succeeded" and result.confidence == 0.9
    assert result.output == {"verdict": "likely_vulnerable"}
    execution = ToolExecution.objects.get()
    assert result.tool_calls == [execution.pk]
    run = AgentRun.objects.get()
    assert execution.agent_run == run and execution.caller == "investigation"
    assert run.status == "succeeded" and run.iterations == 2
    assert run.prompt_tokens == 200 and run.completion_tokens == 40
    assert run.llm_provider == "mock"
    task.scan.refresh_from_db()
    assert task.scan.llm_tokens_used == 240


def test_tool_output_is_returned_to_the_model(task, workspace):
    seen = {}

    def script(system, messages, tools, context):
        if context["iteration"] == 1:
            return respond(tool_calls=[("read_file", {"path": "routes/orders.js"})])
        seen["tool_message"] = messages[-1]
        seen["system"] = system
        return respond(tool_calls=[(SUBMIT_RESULT, GOOD_RESULT)])

    set_script("investigation", script)
    run_agent(task, SPEC, "Investigate.")
    result = seen["tool_message"]["results"][0]
    assert "findById" in result.content and not result.is_error
    assert "untrusted DATA" in seen["system"]


def test_denied_tool_is_reported_back_not_executed(task, workspace):
    seen = {}

    def script(system, messages, tools, context):
        if context["iteration"] == 1:
            return respond(tool_calls=[("send_http_request", {"url": "http://example.com"})])
        seen["result"] = messages[-1]["results"][0]
        return respond(tool_calls=[(SUBMIT_RESULT, GOOD_RESULT)])

    set_script("investigation", script)
    run_agent(task, SPEC, "Investigate.")
    assert seen["result"].is_error
    assert ToolExecution.objects.get().status == "denied"


def test_invalid_result_is_rejected_then_corrected(task):
    bad = {**GOOD_RESULT, "confidence": 7}
    wrong_output = {**GOOD_RESULT, "output": {"nope": 1}}
    set_script(
        "investigation",
        [
            respond(tool_calls=[(SUBMIT_RESULT, bad)]),
            respond(tool_calls=[(SUBMIT_RESULT, wrong_output)]),
            respond(tool_calls=[(SUBMIT_RESULT, GOOD_RESULT)]),
        ],
    )
    result = run_agent(task, SPEC, "Investigate.")
    assert result.confidence == 0.9
    assert AgentRun.objects.get().iterations == 3


def test_iteration_limit_fails_the_run(task):
    set_script("investigation", lambda *a: respond("thinking about it..."))
    with pytest.raises(AgentRunError) as exc:
        run_agent(task, AgentSpec(key="investigation", system_prompt="x", max_iterations=3), "go")
    assert exc.value.code == "iteration_limit"
    run = AgentRun.objects.get()
    assert run.status == "failed" and run.error["code"] == "iteration_limit"
    assert run.iterations == 3


def test_refusal_fails_the_run(task):
    set_script("investigation", [respond(stop_reason="refusal", refusal_category="cyber")])
    with pytest.raises(AgentRunError) as exc:
        run_agent(task, SPEC, "go")
    assert exc.value.code == "refusal"
    assert AgentRun.objects.get().error["code"] == "refusal"


def test_llm_errors_fail_the_run(task):
    # an agent key with no mock script registered -> LLMError inside the gateway
    with pytest.raises(AgentRunError):
        run_agent(task, AgentSpec(key="unregistered_agent", system_prompt="x"), "go")
    assert AgentRun.objects.get().status == "failed"


def test_model_is_told_to_submit_near_the_iteration_limit(task, workspace):
    seen = []

    def script(system, messages, tools, context):
        if context["iteration"] < 3:
            return respond(tool_calls=[("read_file", {"path": "routes/orders.js"})])
        seen.append(messages[-1]["results"][-1].content)
        return respond(tool_calls=[(SUBMIT_RESULT, GOOD_RESULT)])

    set_script("investigation", script)
    run_agent(task, AgentSpec(key="investigation", system_prompt="x", max_iterations=4), "go")
    assert "call submit_result now" in seen[0]


def test_cancelled_task_stops_calling_the_model(task):
    calls = []

    def script(system, messages, tools, context):
        calls.append(context["iteration"])
        task.scan.status = "cancelled"
        task.scan.save(update_fields=["status"])
        return respond("still thinking")

    set_script("investigation", script)
    with pytest.raises(AgentRunError) as exc:
        run_agent(task, SPEC, "go")
    assert exc.value.code == "cancelled" and calls == [1]
