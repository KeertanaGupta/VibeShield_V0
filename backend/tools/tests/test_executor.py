"""Tool Executor (Feature 12) and its audit trail (Feature 14)."""

import pytest

from agents.models import AgentTask, TaskType
from tools import executor as executor_module
from tools.executor import ToolTimeout, execute_tool
from tools.models import ToolExecution
from tools.registry import ToolArgs, ToolContext, ToolError, ToolSpec

pytestmark = pytest.mark.django_db


@pytest.fixture
def task(scan, finding):
    return AgentTask.objects.create(
        scan=scan, finding=finding, type=TaskType.INVESTIGATE_FINDING, queue="investigation_queue"
    )


def only_execution() -> ToolExecution:
    assert ToolExecution.objects.count() == 1
    return ToolExecution.objects.get()


# --- denials are enforced and audited ---------------------------------------------------------


def test_unknown_tool_is_denied_and_logged(task):
    result = execute_tool("run_shell", {"cmd": "rm -rf /"}, caller="investigation", agent_task=task)
    assert result.status == "denied"
    row = only_execution()
    assert row.tool is None and row.tool_name == "run_shell"
    assert row.arguments == {"cmd": "rm -rf /"}
    assert "unknown tool" in row.denial_reason
    assert row.finished_at is not None


def test_caller_outside_whitelist_is_denied(task, workspace):
    # Only the Security Analyzer may run scanners; only Validation/Test may hit the sandbox.
    result = execute_tool("read_file", {"path": "app.js"}, caller="validation", agent_task=task)
    assert result.status == "denied"
    assert "not allowed" in only_execution().denial_reason


def test_llm_agents_can_never_call_github_tools(task):
    for caller in ["mapper", "security_analyzer", "investigation", "validation", "remediation"]:
        result = execute_tool("create_pull_request", {}, caller=caller, agent_task=task)
        assert result.status == "denied"


def test_unimplemented_tool_is_denied_as_not_enabled(monkeypatch, task):
    unimplemented = ToolSpec(
        name="read_file", category="repository", description="", args_model=ToolArgs, func=None
    )
    monkeypatch.setattr(executor_module, "get_spec", lambda name: unimplemented)
    result = execute_tool("read_file", {}, caller="investigation", agent_task=task)
    assert result.status == "denied"
    assert "not enabled" in only_execution().denial_reason


def test_invalid_arguments_are_denied(task, workspace):
    result = execute_tool(
        "read_file", {"path": "app.js", "shell": "true"}, caller="investigation", agent_task=task
    )
    assert result.status == "denied"
    assert "invalid arguments" in only_execution().denial_reason


def test_non_object_arguments_are_denied(task):
    result = execute_tool("read_file", "app.js", caller="investigation", agent_task=task)
    assert result.status == "denied"
    assert only_execution().arguments == {"non_object_arguments": "'app.js'"}


@pytest.mark.parametrize("path", ["../../etc/passwd", "/etc/passwd", "routes/../../x", "C:/x"])
def test_path_escape_is_denied(task, workspace, path):
    result = execute_tool("read_file", {"path": path}, caller="investigation", agent_task=task)
    assert result.status == "denied"


def test_symlink_escape_is_denied(task, workspace, tmp_path):
    secret = tmp_path / "host-secret.txt"
    secret.write_text("TOKEN=abc")
    try:
        (workspace / "link.txt").symlink_to(secret)
    except OSError:
        pytest.skip("symlinks not supported here")
    result = execute_tool(
        "read_file", {"path": "link.txt"}, caller="investigation", agent_task=task
    )
    assert result.status == "denied"


def test_missing_workspace_is_denied(task):
    result = execute_tool("list_files", {}, caller="investigation", agent_task=task)
    assert result.status == "denied"
    assert "workspace" in only_execution().denial_reason


# --- success, failure, timeout ----------------------------------------------------------------


def test_successful_call_records_output_hash_and_duration(task, workspace):
    result = execute_tool(
        "read_file", {"path": "routes/orders.js"}, caller="investigation", agent_task=task
    )
    assert result.ok
    assert "findById" in result.output["content"]
    row = only_execution()
    assert row.status == "succeeded"
    assert row.tool.name == "read_file"
    assert row.agent_task == task and row.caller == "investigation"
    assert len(row.output_sha256) == 64
    assert row.duration_ms is not None and row.started_at <= row.finished_at


def _fake_spec(func, **kwargs) -> ToolSpec:
    return ToolSpec(
        name="read_file",
        category="repository",
        description="",
        args_model=ToolArgs,
        func=func,
        **kwargs,
    )


def test_tool_error_is_recorded_as_failed(monkeypatch, task):
    def boom(ctx, args):
        raise ToolError("file vanished")

    monkeypatch.setattr(executor_module, "get_spec", lambda name: _fake_spec(boom))
    result = execute_tool("read_file", {}, caller="investigation", agent_task=task)
    assert result.status == "failed"
    assert only_execution().error == {"code": "tool_error", "message": "file vanished"}


def test_unexpected_exception_is_recorded_not_raised(monkeypatch, task):
    def crash(ctx, args):
        raise KeyError("bug")

    monkeypatch.setattr(executor_module, "get_spec", lambda name: _fake_spec(crash))
    result = execute_tool("read_file", {}, caller="investigation", agent_task=task)
    assert result.status == "failed"
    assert only_execution().error["code"] == "internal_error"


def test_timeout_is_recorded(monkeypatch, task):
    def slow(ctx, args):
        raise ToolTimeout("took too long")

    monkeypatch.setattr(executor_module, "get_spec", lambda name: _fake_spec(slow))
    result = execute_tool("read_file", {}, caller="investigation", agent_task=task)
    assert result.status == "timed_out"
    assert only_execution().error["code"] == "timeout"


def test_large_output_is_truncated_in_the_audit_log(monkeypatch, settings, task):
    settings.TOOL_OUTPUT_MAX_BYTES = 100
    monkeypatch.setattr(
        executor_module, "get_spec", lambda name: _fake_spec(lambda c, a: {"data": "x" * 1000})
    )
    result = execute_tool("read_file", {}, caller="investigation", agent_task=task)
    assert result.ok and len(result.output["data"]) == 1000  # the agent gets the full output
    stored = only_execution().output
    assert stored["truncated"] is True and stored["original_bytes"] > 1000


# --- approval gate (design rule 6) ------------------------------------------------------------


@pytest.fixture(autouse=False)
def pr_tool_enabled(db):
    from tools.models import Tool

    Tool.objects.filter(name="create_pull_request").update(enabled=True)


def test_disabled_tool_row_acts_as_kill_switch(task, workspace):
    from tools.models import Tool

    Tool.objects.filter(name="read_file").update(enabled=False)
    result = execute_tool("read_file", {"path": "app.js"}, caller="investigation", agent_task=task)
    assert result.status == "denied"


def test_approval_gated_tool_is_denied_without_approval(monkeypatch, task, pr_tool_enabled):
    ran = []
    spec = _fake_spec(lambda c, a: ran.append(1) or {}, requires_approval=True)
    monkeypatch.setattr(executor_module, "get_spec", lambda name: spec)
    monkeypatch.setattr(executor_module, "is_allowed", lambda caller, name: True)
    result = execute_tool("create_pull_request", {}, caller="system", agent_task=task)
    assert result.status == "denied"
    assert "Approval" in only_execution().denial_reason
    assert ran == []


def test_approval_gated_tool_runs_with_approval(monkeypatch, task, finding, user, pr_tool_enabled):
    from remediation.models import Approval, Patch

    patch = Patch.objects.create(finding=finding, version=1, diff="d")
    Approval.objects.create(finding=finding, patch=patch, reviewer=user, decision="approved")
    spec = _fake_spec(lambda c, a: {"ok": True}, requires_approval=True)
    monkeypatch.setattr(executor_module, "get_spec", lambda name: spec)
    monkeypatch.setattr(executor_module, "is_allowed", lambda caller, name: True)
    result = execute_tool("create_pull_request", {}, caller="system", agent_task=task)
    assert result.ok


def test_rejected_review_does_not_count_as_approval(
    monkeypatch, task, finding, user, pr_tool_enabled
):
    from remediation.models import Approval, Patch

    patch = Patch.objects.create(finding=finding, version=1, diff="d")
    Approval.objects.create(finding=finding, patch=patch, reviewer=user, decision="rejected")
    spec = _fake_spec(lambda c, a: {"ok": True}, requires_approval=True)
    monkeypatch.setattr(executor_module, "get_spec", lambda name: spec)
    monkeypatch.setattr(executor_module, "is_allowed", lambda caller, name: True)
    assert execute_tool("create_pull_request", {}, caller="system", agent_task=task).status == (
        "denied"
    )


def test_context_comes_from_the_task_not_the_caller(task, workspace):
    ctx = executor_module.build_context("investigation", task)
    assert ctx == ToolContext(
        caller="investigation",
        workspace=workspace,
        scan_id=task.scan_id,
        finding_id=task.finding_id,
        agent_task_id=task.pk,
    )
