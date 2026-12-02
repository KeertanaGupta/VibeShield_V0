"""The allowed state transitions — defined once, enforced only through `transition()`.

Architecture §6. Only the Orchestrator (agents/orchestrator.py) and the approval service call
`transition`; the LLM can never move state directly (design rule 2). Every transition is
written to the StateTransition audit table (Feature 14).
"""

from __future__ import annotations

from django.db import transaction
from django.utils import timezone

from agents.models import StateTransition, TaskStatus
from findings.models import FindingStatus as F
from scans.models import ScanStatus

T = TaskStatus

TASK_TRANSITIONS: dict[str, set[str]] = {
    T.QUEUED: {T.RUNNING, T.CANCELLED, T.WAITING_APPROVAL},
    T.RUNNING: {T.COMPLETED, T.FAILED, T.QUEUED, T.WAITING_APPROVAL, T.CANCELLED},
    T.WAITING_APPROVAL: {T.COMPLETED, T.FAILED, T.CANCELLED},
    T.COMPLETED: set(),
    T.FAILED: set(),
    T.CANCELLED: set(),
}

FINDING_TRANSITIONS: dict[str, set[str]] = {
    F.CANDIDATE: {F.INVESTIGATING, F.REJECTED, F.ERROR},
    F.INVESTIGATING: {F.VALIDATING, F.CONFIRMED, F.REJECTED, F.UNVALIDATED, F.ERROR},
    F.VALIDATING: {F.CONFIRMED, F.REJECTED, F.UNVALIDATED, F.ERROR},
    F.CONFIRMED: {F.PATCHING, F.ERROR},
    F.PATCHING: {F.TESTING, F.FIX_FAILED, F.MANUAL_FIX, F.ERROR},
    F.TESTING: {F.FIXED, F.PATCHING, F.FIX_FAILED, F.ERROR},
    F.FIXED: {F.APPROVED, F.PATCH_REJECTED, F.REGRESSED},
    F.APPROVED: {F.PR_OPENED, F.REGRESSED},
    F.PR_OPENED: {F.REGRESSED},
    F.REGRESSED: {F.INVESTIGATING},
    F.REJECTED: set(),
    F.UNVALIDATED: set(),
    F.FIX_FAILED: set(),
    F.MANUAL_FIX: set(),
    F.PATCH_REJECTED: set(),
    F.ERROR: set(),
}

FINDING_TERMINAL = {k for k, v in FINDING_TRANSITIONS.items() if not v} | {F.PR_OPENED}
FINDING_AWAITING_HUMAN = {F.FIXED, F.APPROVED}

S = ScanStatus
SCAN_TRANSITIONS: dict[str, set[str]] = {
    S.QUEUED: {S.RUNNING, S.FAILED, S.CANCELLED},
    S.RUNNING: {S.AWAITING_REVIEW, S.COMPLETED, S.FAILED, S.CANCELLED},
    S.AWAITING_REVIEW: {S.COMPLETED, S.FAILED, S.CANCELLED},
    S.COMPLETED: set(),
    S.FAILED: set(),
    S.CANCELLED: set(),
}

_TABLES = {
    "agenttask": TASK_TRANSITIONS,
    "finding": FINDING_TRANSITIONS,
    "scan": SCAN_TRANSITIONS,
}


class IllegalTransition(Exception):
    pass


def allowed(obj, to_state: str) -> bool:
    table = _TABLES[obj._meta.model_name]
    return to_state in table.get(obj.status, set())


def _scan_id(obj) -> int:
    name = obj._meta.model_name
    return obj.pk if name == "scan" else obj.scan_id


@transaction.atomic
def transition(obj, to_state: str, *, reason: str = "", actor: str = "orchestrator", **fields):
    """Move `obj` (Scan, Finding or AgentTask) to `to_state` if the table allows it.

    The row is re-read under a lock so concurrent workers cannot race. Extra `fields` are
    saved in the same update. Returns the refreshed object.
    """
    model = type(obj)
    locked = model.objects.select_for_update().get(pk=obj.pk)
    from_state = locked.status
    if from_state == to_state and not fields:
        return locked
    if from_state != to_state and not allowed(locked, to_state):
        raise IllegalTransition(
            f"{model.__name__} {obj.pk}: {from_state} -> {to_state} is not allowed"
        )
    locked.status = to_state
    for name, value in fields.items():
        setattr(locked, name, value)
    if model._meta.model_name in {"agenttask", "scan"}:
        if to_state == "running" and locked.started_at is None:
            locked.started_at = timezone.now()
        if to_state in {"completed", "failed", "cancelled"}:
            locked.finished_at = timezone.now()
    locked.save()
    if from_state != to_state:
        StateTransition.objects.create(
            scan_id=_scan_id(locked),
            object_type=model._meta.model_name,
            object_id=locked.pk,
            from_state=from_state,
            to_state=to_state,
            reason=reason[:1000],
            actor=actor[:60],
        )
    # keep the caller's instance in sync
    obj.__dict__.update({k: v for k, v in locked.__dict__.items() if not k.startswith("_")})
    return locked
