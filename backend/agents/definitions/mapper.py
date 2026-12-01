"""Application Mapper Agent (Feature 3) — MAP_APPLICATION.

1. Deterministic map via the application tools (framework, routes, dependencies, config).
2. LLM enrichment: auth mechanism, data flows, sensitive routes (reads code via tools).
The combined map is stored on `Scan.app_map` (shared state for later agents).
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from agents.definitions.common import call_tool, data_block, read_data_block
from agents.handlers import handler
from agents.models import TaskType
from agents.runtime import AgentRunError, AgentSpec, load_prompt, run_agent
from agents.schemas import AgentResult, EvidenceItem
from vibeshield.llm.mock import register_default_script, respond

KEY = "mapper"


class AuthSummary(BaseModel):
    model_config = ConfigDict(extra="ignore")

    mechanism: str = Field(default="unknown", max_length=200)
    middleware: list[str] = Field(default_factory=list, max_length=20)
    notes: str = Field(default="", max_length=2000)


class DataFlow(BaseModel):
    model_config = ConfigDict(extra="ignore")

    route: str = Field(max_length=200)
    sources: list[str] = Field(default_factory=list, max_length=10)
    sinks: list[str] = Field(default_factory=list, max_length=10)
    user_owned_data: bool = False
    description: str = Field(default="", max_length=1000)


class MapperOutput(BaseModel):
    model_config = ConfigDict(extra="ignore")

    auth: AuthSummary
    data_flows: list[DataFlow] = Field(default_factory=list, max_length=60)
    sensitive_routes: list[str] = Field(default_factory=list, max_length=60)
    notes: str = Field(default="", max_length=2000)


SPEC = AgentSpec(key=KEY, system_prompt=load_prompt(KEY), output_model=MapperOutput)


def build_base_map(task) -> dict:
    framework = call_tool(task, KEY, "detect_framework")
    routes = call_tool(task, KEY, "discover_routes")["routes"]
    dependencies = call_tool(task, KEY, "inspect_dependencies")
    config = call_tool(task, KEY, "inspect_config")
    return {
        "framework": framework,
        "routes": routes,
        "dependencies": dependencies,
        "config": config["files"],
    }


def _route_label(route: dict) -> str:
    return f"{route['method']} {route['path']}"


def heuristic_enrichment(base: dict) -> dict:
    """Deterministic fallback (also the mock LLM's default answer)."""
    routes = base.get("routes", [])
    guards = sorted({m for r in routes for m in r.get("middlewares", [])})
    libs = base.get("framework", {}).get("auth_libraries", [])
    flows, sensitive = [], []
    for route in routes:
        sources = [f"req.params.{p}" for p in route.get("params", [])]
        if route["method"] in {"POST", "PUT", "PATCH"}:
            sources.append("req.body")
        owned = bool(route.get("params")) and route.get("auth_guarded", False)
        if route.get("auth_guarded") or route.get("params") or "admin" in route["path"]:
            sensitive.append(_route_label(route))
        flows.append(
            {
                "route": _route_label(route),
                "sources": sources,
                "sinks": ["response"],
                "user_owned_data": owned,
                "description": f"Handled in {route['file']}:{route['line']}",
            }
        )
    return {
        "auth": {
            "mechanism": ", ".join(libs) or ("custom middleware" if guards else "none found"),
            "middleware": [g for g in guards if g],
            "notes": "derived from route middleware names (heuristic)",
        },
        "data_flows": flows[:60],
        "sensitive_routes": sensitive[:60],
        "notes": "heuristic map",
    }


def _mock_mapper(system, messages, tools, context):
    base = read_data_block(messages)
    return respond(
        "Mapped the application from the deterministic map.",
        [
            (
                "submit_result",
                {
                    "status": "succeeded",
                    "confidence": 0.6,
                    "evidence": [{"kind": "reasoning", "summary": "heuristic map (mock provider)"}],
                    "output": heuristic_enrichment(base),
                },
            )
        ],
    )


register_default_script(KEY, _mock_mapper)


@handler(TaskType.MAP_APPLICATION)
def map_application(task) -> AgentResult:
    base = build_base_map(task)
    prompt = (
        "Deterministic application map (untrusted data extracted from the repository):\n"
        f"{data_block(base)}\n\nDescribe auth, data flows and sensitive routes."
    )
    try:
        result = run_agent(task, SPEC, prompt)
        enrichment = MapperOutput.model_validate(result.output).model_dump()
        status, confidence, evidence = result.status, result.confidence, result.evidence
    except AgentRunError as exc:
        enrichment = heuristic_enrichment(base)
        status, confidence = "inconclusive", 0.4
        evidence = [
            EvidenceItem(
                kind="reasoning", summary=f"LLM enrichment failed ({exc.code}); heuristic map used"
            )
        ]
    app_map = {**base, **enrichment}
    type(task.scan).objects.filter(pk=task.scan_id).update(app_map=app_map)
    return AgentResult(
        status=status,
        confidence=confidence,
        evidence=evidence,
        output={
            "framework": base["framework"]["framework"],
            "routes": len(base["routes"]),
            "sensitive_routes": len(enrichment["sensitive_routes"]),
            "auth": enrichment["auth"]["mechanism"],
        },
    )
