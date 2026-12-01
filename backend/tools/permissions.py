"""Per-agent tool whitelist (architecture §7.2). The single source of truth.

`system` is Orchestrator/service code, never an LLM agent. GitHub tools are system-only.
"""

from agents.models import AgentKey

SYSTEM = "system"

M = AgentKey.MAPPER.value
SA = AgentKey.SECURITY_ANALYZER.value
I = AgentKey.INVESTIGATION.value  # noqa: E741
V = AgentKey.VALIDATION.value
R = AgentKey.REMEDIATION.value
T = AgentKey.TEST_VERIFICATION.value

TOOL_WHITELIST: dict[str, frozenset[str]] = {
    # Repository
    "list_files": frozenset({M, SA, I, R, T}),
    "read_file": frozenset({M, SA, I, R, T}),
    "search_code": frozenset({M, SA, I, R}),
    "inspect_git_diff": frozenset({M, I, SYSTEM}),
    # Application
    "detect_framework": frozenset({M}),
    "discover_routes": frozenset({M}),
    "inspect_dependencies": frozenset({M, SA}),
    "inspect_config": frozenset({M, SA}),
    # Security
    "run_semgrep": frozenset({SA}),
    "run_secret_scan": frozenset({SA}),
    "run_dependency_scan": frozenset({SA}),
    # Runtime
    "start_sandbox": frozenset({V, T}),
    "send_http_request": frozenset({V, T}),
    "read_sandbox_logs": frozenset({V, T}),
    "stop_sandbox": frozenset({V, T, SYSTEM}),
    # Testing
    "run_unit_tests": frozenset({T}),
    "run_integration_tests": frozenset({T}),
    "run_security_regression": frozenset({T}),
    # Remediation
    "create_patch": frozenset({R}),
    "apply_patch_to_workspace": frozenset({T}),
    "generate_diff": frozenset({R, T}),
    # GitHub — system only, approval required
    "create_branch": frozenset({SYSTEM}),
    "create_pull_request": frozenset({SYSTEM}),
}

AGENT_NAMES = {
    M: "Application Mapper Agent",
    SA: "Security Analyzer Agent",
    I: "Investigation Agent",
    V: "Validation Agent",
    R: "Remediation Agent",
    T: "Test/Verification Agent",
}


def is_allowed(caller: str, tool_name: str) -> bool:
    return caller in TOOL_WHITELIST.get(tool_name, frozenset())


def tools_for(caller: str) -> list[str]:
    return sorted(name for name, callers in TOOL_WHITELIST.items() if caller in callers)
