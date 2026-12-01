"""Tool registry: every tool an agent may call, with its argument schema (architecture §7).

A tool is a plain Python function `func(ctx, args) -> dict` plus a Pydantic model for its
arguments. No tool accepts a free-form command string and no tool runs a shell (design rule 3).
Tools listed in `TOOL_CATALOG` but not yet implemented are registered as *disabled*; the
executor denies them until their feature lands.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict


class ToolArgs(BaseModel):
    """Base class for tool argument models: unknown arguments are rejected."""

    model_config = ConfigDict(extra="forbid", frozen=True)


class NoArgs(ToolArgs):
    pass


@dataclass(frozen=True)
class ToolContext:
    """What a tool is allowed to touch for one call. Built by the executor, never by the LLM."""

    caller: str
    workspace: Path | None = None
    scan_id: int | None = None
    finding_id: int | None = None
    agent_task_id: int | None = None
    sandbox_run_id: int | None = None
    extra: dict[str, Any] = field(default_factory=dict)


class ToolError(Exception):
    """A tool failed in an expected way (bad file, scanner error, ...). Recorded as `failed`."""


class ToolDenied(Exception):
    """A guard refused the call before it ran. Recorded as `denied`."""


ToolFunc = Callable[[ToolContext, Any], dict]
Guard = Callable[[ToolContext, Any], None]


@dataclass(frozen=True)
class ToolSpec:
    name: str
    category: str
    description: str
    args_model: type[ToolArgs]
    func: ToolFunc | None = None  # None = not implemented yet (disabled)
    requires_approval: bool = False
    timeout_seconds: int = 60
    guards: tuple[Guard, ...] = ()
    needs_workspace: bool = False

    @property
    def implemented(self) -> bool:
        return self.func is not None

    def json_schema(self) -> dict:
        return self.args_model.model_json_schema()


# --- The catalog (design doc §11) -------------------------------------------------------------
# name -> (category, description, requires_approval). Implementations attach via @tool().
TOOL_CATALOG: dict[str, tuple[str, str, bool]] = {
    # Repository
    "list_files": ("repository", "List files under a directory of the scan workspace.", False),
    "read_file": ("repository", "Read a text file (or a line range) from the workspace.", False),
    "search_code": ("repository", "Search the workspace by text or semantically.", False),
    "inspect_git_diff": ("repository", "Show the diff between two commits.", False),
    # Application
    "detect_framework": ("application", "Detect the web framework and runtime.", False),
    "discover_routes": ("application", "Discover HTTP routes and API endpoints.", False),
    "inspect_dependencies": ("application", "List dependencies from lockfiles.", False),
    "inspect_config": ("application", "Read known config files with secrets masked.", False),
    # Security
    "run_semgrep": ("security", "Run Semgrep with fixed rule packs and custom rules.", False),
    "run_secret_scan": ("security", "Run gitleaks; secrets are redacted.", False),
    "run_dependency_scan": ("security", "Run osv-scanner on lockfiles.", False),
    # Runtime
    "start_sandbox": ("runtime", "Start the target app in a fixed-spec sandbox.", False),
    "send_http_request": ("runtime", "Send an HTTP request to the current sandbox only.", False),
    "read_sandbox_logs": ("runtime", "Read logs of the current sandbox run.", False),
    "stop_sandbox": ("runtime", "Stop and destroy the current sandbox.", False),
    # Testing
    "run_unit_tests": ("testing", "Run the target's unit tests in the sandbox.", False),
    "run_integration_tests": (
        "testing",
        "Run the target's integration tests in the sandbox.",
        False,
    ),
    "run_security_regression": ("testing", "Replay the recorded exploit.", False),
    # Remediation
    "create_patch": ("remediation", "Record a unified-diff patch for a finding.", False),
    "apply_patch_to_workspace": ("remediation", "Apply a patch to an isolated copy.", False),
    "generate_diff": ("remediation", "Produce the diff of a patched workspace.", False),
    # GitHub
    "create_branch": ("github", "Create a fix branch on the connected repository.", True),
    "create_pull_request": ("github", "Open a pull request (requires an Approval).", True),
}

_REGISTRY: dict[str, ToolSpec] = {}


def tool(
    name: str,
    args_model: type[ToolArgs],
    *,
    timeout_seconds: int = 60,
    guards: tuple[Guard, ...] = (),
    needs_workspace: bool = False,
):
    """Decorator that attaches an implementation to a catalog entry."""
    if name not in TOOL_CATALOG:
        raise ValueError(f"{name} is not in TOOL_CATALOG (design doc §11)")

    def decorator(func: ToolFunc) -> ToolFunc:
        category, description, requires_approval = TOOL_CATALOG[name]
        _REGISTRY[name] = ToolSpec(
            name=name,
            category=category,
            description=description,
            args_model=args_model,
            func=func,
            requires_approval=requires_approval,
            timeout_seconds=timeout_seconds,
            guards=guards,
            needs_workspace=needs_workspace,
        )
        return func

    return decorator


def _load_implementations() -> None:
    # Importing the modules runs their @tool decorators.
    from tools.impl import (  # noqa: F401
        application,
        github,
        remediation,
        repository,
        runtime,
        security,
        testing,
    )


def get_registry() -> dict[str, ToolSpec]:
    """All catalog tools; unimplemented ones come back as disabled specs."""
    _load_implementations()
    specs = dict(_REGISTRY)
    for name, (category, description, requires_approval) in TOOL_CATALOG.items():
        specs.setdefault(
            name,
            ToolSpec(
                name=name,
                category=category,
                description=description,
                args_model=NoArgs,
                requires_approval=requires_approval,
            ),
        )
    return specs


def get_spec(name: str) -> ToolSpec | None:
    return get_registry().get(name)
