"""Registry of task handlers: one function per AgentTask type.

A handler does the work of one attempt and returns an AgentResult. It never changes Scan,
Finding or AgentTask status — the Orchestrator does that from the result (design rule 2).
Handler modules register themselves with @handler and are listed in HANDLER_MODULES.
"""

from __future__ import annotations

import importlib
from collections.abc import Callable

from agents.schemas import AgentResult

Handler = Callable[["object"], AgentResult]

HANDLER_MODULES: list[str] = [
    "integrations.prepare",  # PREPARE_REPOSITORY (Feature 1)
    "agents.definitions.static_scans",  # RUN_STATIC_SCANS (Feature 4)
    "agents.definitions.mapper",  # MAP_APPLICATION (Feature 3)
    "agents.definitions.security_analyzer",  # ANALYZE_FINDINGS (Feature 5)
    "agents.definitions.investigation",  # INVESTIGATE_FINDING (Feature 6)
    "agents.definitions.validation",  # VALIDATE_FINDING (Feature 7)
    "agents.definitions.remediation",  # GENERATE_PATCH (Feature 8)
    "agents.definitions.test_verification",  # RUN_TESTS, RECORD_VERIFICATION (Feature 9)
    "integrations.pull_request",  # CREATE_PULL_REQUEST (Feature 10)
]

_HANDLERS: dict[str, Handler] = {}
_loaded = False


class NonRetryableError(Exception):
    """The task cannot succeed by retrying (bad input, missing prerequisite, ...)."""

    def __init__(self, message: str, code: str = "non_retryable"):
        super().__init__(message)
        self.code = code


def handler(task_type: str):
    def decorator(func: Handler) -> Handler:
        _HANDLERS[task_type] = func
        return func

    return decorator


def get_handler(task_type: str) -> Handler | None:
    global _loaded
    if not _loaded:
        for module in HANDLER_MODULES:
            importlib.import_module(module)
        _loaded = True
    return _HANDLERS.get(task_type)


def override_handler(task_type: str, func: Handler | None) -> Handler | None:
    """Test helper: replace (or remove) a handler; returns the previous one."""
    get_handler(task_type)
    previous = _HANDLERS.get(task_type)
    if func is None:
        _HANDLERS.pop(task_type, None)
    else:
        _HANDLERS[task_type] = func
    return previous
