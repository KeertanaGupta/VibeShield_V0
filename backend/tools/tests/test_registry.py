import pytest

from agents.models import Agent, AgentKey
from tools.models import Tool
from tools.permissions import SYSTEM, TOOL_WHITELIST, tools_for
from tools.registry import TOOL_CATALOG, get_registry
from tools.sync import sync_tools_and_agents


def test_catalog_matches_design_doc_section_11():
    assert len(TOOL_CATALOG) == 23
    assert set(TOOL_WHITELIST) == set(TOOL_CATALOG)


def test_only_validation_and_test_agents_get_runtime_tools():
    for name in ["start_sandbox", "send_http_request", "read_sandbox_logs"]:
        assert TOOL_WHITELIST[name] == {"validation", "test_verification"}


def test_github_tools_are_system_only_and_approval_gated():
    registry = get_registry()
    for name in ["create_branch", "create_pull_request"]:
        assert TOOL_WHITELIST[name] == {SYSTEM}
        assert registry[name].requires_approval


def test_every_agent_has_tools():
    for key in AgentKey.values:
        assert tools_for(key), key


@pytest.mark.django_db
def test_sync_creates_tools_and_agent_whitelists():
    sync_tools_and_agents()
    assert Tool.objects.count() == 23
    registry = get_registry()
    for tool in Tool.objects.all():
        assert tool.enabled == registry[tool.name].implemented, tool.name
    assert Agent.objects.count() == 6
    validation = Agent.objects.get(key="validation")
    assert set(validation.allowed_tools.values_list("name", flat=True)) == set(
        tools_for("validation")
    )
    sync_tools_and_agents()  # idempotent
    assert Tool.objects.count() == 23
