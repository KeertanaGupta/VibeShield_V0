"""Mirror the code registry and whitelist into the Tool and Agent tables.

Code is the source of truth; the DB copy exists for the audit trail, the admin and the
dashboard. Runs automatically after `migrate` (see ToolsConfig.ready) and via `sync_tools`.
"""

from django.db import transaction

from agents.models import Agent
from tools.models import Tool
from tools.permissions import AGENT_NAMES, TOOL_WHITELIST
from tools.registry import get_registry


@transaction.atomic
def sync_tools_and_agents() -> dict[str, int]:
    tools: dict[str, Tool] = {}
    for name, spec in get_registry().items():
        tool, _ = Tool.objects.update_or_create(
            name=name,
            defaults={
                "category": spec.category,
                "description": spec.description,
                "args_schema": spec.json_schema(),
                "requires_approval": spec.requires_approval,
                "timeout_seconds": spec.timeout_seconds,
                "enabled": spec.implemented,
            },
        )
        tools[name] = tool

    for key, display_name in AGENT_NAMES.items():
        agent, _ = Agent.objects.update_or_create(key=key, defaults={"name": display_name})
        allowed = [tools[name] for name, callers in TOOL_WHITELIST.items() if key in callers]
        agent.allowed_tools.set(allowed)

    return {"tools": len(tools), "agents": len(AGENT_NAMES)}
