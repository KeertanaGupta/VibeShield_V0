"""Agent Orchestrator (Feature 11): the only component that creates tasks and moves state.

Flow (design doc §6):
    Orchestrator -> AgentTask (DB) -> Celery queue -> worker -> handler (agent/tool) -> result
    -> Orchestrator.on_task_completed decides the next step from a deterministic policy.

The LLM's `next_action` is advisory only; decisions below read validated result fields and
are always checked against the state machines in agents/state_machine.py.
"""

from __future__ import annotations

import logging

from celery.exceptions import SoftTimeLimitExceeded
from django.conf import settings
from django.db import transaction

from agents.handlers import NonRetryableError, get_handler
from agents.models import Agent, AgentTask, TaskStatus, TaskType
from agents.schemas import AgentResult
from agents.state_machine import FINDING_AWAITING_HUMAN, FINDING_TERMINAL, transition
from findings.models import Category, Evidence, Finding
from findings.models import FindingStatus as FS
from scans.models import Scan, ScanPhase, ScanStatus
from vibeshield.queues import TASK_TYPE_QUEUE

logger = logging.getLogger(__name__)

TT = TaskType

# Which agent owns each task type (None = system code or a human gate).
TASK_AGENT: dict[str, str | None] = {
    TT.PREPARE_REPOSITORY: None,
    TT.MAP_APPLICATION: "mapper",
    TT.RUN_STATIC_SCANS: "security_analyzer",
    TT.ANALYZE_FINDINGS: "security_analyzer",
    TT.INVESTIGATE_FINDING: "investigation",
    TT.VALIDATE_FINDING: "validation",
    TT.GENERATE_PATCH: "remediation",
    TT.RUN_TESTS: "test_verification",
    TT.RECORD_VERIFICATION: "test_verification",
    TT.HUMAN_REVIEW: None,
    TT.CREATE_PULL_REQUEST: None,
}

TASK_TIMEOUTS: dict[str, int] = {
    TT.PREPARE_REPOSITORY: 900,  # includes embedding the code index
    # model-driven steps: a local 8B model on a laptop GPU needs minutes per turn
    TT.MAP_APPLICATION: 1800,
    TT.ANALYZE_FINDINGS: 1800,
    TT.INVESTIGATE_FINDING: 1800,
    TT.VALIDATE_FINDING: 1800,
    TT.GENERATE_PATCH: 1800,
    TT.RUN_TESTS: 1200,
}

# Categories confirmed at runtime in the sandbox; the others from static evidence (Feature 7).
RUNTIME_CATEGORIES = {Category.BROKEN_ACCESS_CONTROL, Category.INJECTION, Category.AUTH_WEAKNESS}

ACTIVE_TASK_STATES = {TaskStatus.QUEUED, TaskStatus.RUNNING}


# --- task creation and dispatch ---------------------------------------------------------------


def _enqueue(task: AgentTask, countdown: int = 0) -> None:
    from agents.tasks import execute_agent_task

    def send():
        result = execute_agent_task.apply_async(
            kwargs={"agent_task_id": task.pk, "task_type": task.type},
            countdown=countdown,
            soft_time_limit=task.timeout_seconds,
            time_limit=task.timeout_seconds + 30,
        )
        AgentTask.objects.filter(pk=task.pk).update(celery_task_id=result.id or "")

    transaction.on_commit(send)


def create_task(
    scan: Scan,
    task_type: str,
    *,
    finding: Finding | None = None,
    input: dict | None = None,
    depends_on: list[AgentTask] | None = None,
) -> AgentTask:
    agent_key = TASK_AGENT[task_type]
    task = AgentTask.objects.create(
        scan=scan,
        finding=finding,
        agent=Agent.objects.get(key=agent_key) if agent_key else None,
        type=task_type,
        queue=TASK_TYPE_QUEUE[task_type] or "",
        input=input or {},
        constraints={"sandbox_only": task_type in {TT.VALIDATE_FINDING, TT.RUN_TESTS}},
        max_attempts=settings.ORCHESTRATOR_MAX_ATTEMPTS,
        timeout_seconds=TASK_TIMEOUTS.get(task_type, 600),
    )
    if depends_on:
        task.depends_on.set(depends_on)
    if task_type == TT.HUMAN_REVIEW:
        transition(task, TaskStatus.WAITING_APPROVAL, reason="awaiting human review")
    else:
        _enqueue(task)
    return task


# --- scan lifecycle ---------------------------------------------------------------------------


@transaction.atomic
def start_scan(scan: Scan) -> AgentTask:
    transition(scan, ScanStatus.RUNNING, reason="scan started", phase=ScanPhase.PREPARING)
    return create_task(scan, TT.PREPARE_REPOSITORY)


@transaction.atomic
def cancel_scan(scan: Scan, actor: str = "user") -> None:
    for task in scan.tasks.filter(
        status__in=[TaskStatus.QUEUED, TaskStatus.RUNNING, TaskStatus.WAITING_APPROVAL]
    ):
        transition(task, TaskStatus.CANCELLED, reason="scan cancelled", actor=actor)
    scan.refresh_from_db()
    if scan.status not in {ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED}:
        transition(scan, ScanStatus.CANCELLED, reason="cancelled by user", actor=actor)


def _scan_is_closed(scan: Scan) -> bool:
    scan.refresh_from_db(fields=["status"])
    return scan.status in {ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED}


def maybe_finish_scan(scan: Scan) -> None:
    """Close the scan when no work is pending; wait for humans if fixes need review."""
    if _scan_is_closed(scan):
        return
    if scan.tasks.filter(status__in=ACTIVE_TASK_STATES).exists():
        return
    findings = list(scan.findings.values_list("status", flat=True))
    if any(s not in FINDING_TERMINAL | FINDING_AWAITING_HUMAN for s in findings):
        return
    if any(s in FINDING_AWAITING_HUMAN for s in findings):
        if scan.status != ScanStatus.AWAITING_REVIEW:
            transition(
                scan,
                ScanStatus.AWAITING_REVIEW,
                reason="fixes await human review",
                phase=ScanPhase.DONE,
            )
        return
    transition(scan, ScanStatus.COMPLETED, reason="all findings resolved", phase=ScanPhase.DONE)


def _fail_scan(scan: Scan, reason: str) -> None:
    for task in scan.tasks.filter(status=TaskStatus.QUEUED):
        transition(task, TaskStatus.CANCELLED, reason=f"scan failed: {reason}")
    if not _scan_is_closed(scan):
        transition(scan, ScanStatus.FAILED, reason=reason, error={"message": reason})


# --- worker entry point -----------------------------------------------------------------------


def execute_task(agent_task_id: int) -> None:
    """Run one attempt of a task. Called by the Celery worker; idempotent."""
    with transaction.atomic():
        task = AgentTask.objects.select_for_update().get(pk=agent_task_id)
        if task.status != TaskStatus.QUEUED:
            logger.info("Skipping T-%s in state %s", task.pk, task.status)
            return
        transition(
            task,
            TaskStatus.RUNNING,
            reason=f"attempt {task.attempt + 1}",
            attempt=task.attempt + 1,
        )

    handler = get_handler(task.type)
    if handler is None:
        _on_failure(task, "no_handler", f"no handler registered for {task.type}", retry=False)
        return
    try:
        result = handler(task)
        if not isinstance(result, AgentResult):
            result = AgentResult.model_validate(result)
    except SoftTimeLimitExceeded:
        _on_failure(task, "timeout", f"exceeded {task.timeout_seconds}s", retry=True)
        return
    except NonRetryableError as exc:
        _on_failure(task, exc.code, str(exc), retry=False)
        return
    except Exception as exc:  # agent/tool/LLM failure: retry within max_attempts
        code = getattr(exc, "code", type(exc).__name__)
        logger.exception("Task T-%s attempt %s failed", task.pk, task.attempt)
        _on_failure(task, code, str(exc)[:2000], retry=True)
        return
    _on_success(task, result)


def _on_failure(task: AgentTask, code: str, message: str, *, retry: bool) -> None:
    error = {"code": code, "message": message, "attempt": task.attempt}
    task.refresh_from_db()
    if task.status != TaskStatus.RUNNING:
        return  # cancelled meanwhile
    if retry and task.attempt < task.max_attempts:
        transition(task, TaskStatus.QUEUED, reason=f"retry after {code}", error=error)
        _enqueue(task, countdown=min(60, 5 * 2 ** (task.attempt - 1)))
        return
    transition(task, TaskStatus.FAILED, reason=f"{code}: {message[:200]}", error=error)
    on_task_failed(task)


def _on_success(task: AgentTask, result: AgentResult) -> None:
    task.refresh_from_db()
    if task.status != TaskStatus.RUNNING:
        return
    _record_evidence(task, result)
    transition(
        task,
        TaskStatus.COMPLETED,
        reason=f"result: {result.status}",
        result=result.model_dump(mode="json"),
        error=None,
    )
    on_task_completed(task, result)


def _record_evidence(task: AgentTask, result: AgentResult) -> None:
    if task.finding_id is None:
        return
    from tools.models import ToolExecution

    valid_ids = set(ToolExecution.objects.filter(agent_task=task).values_list("id", flat=True))
    Evidence.objects.bulk_create(
        [
            Evidence(
                finding_id=task.finding_id,
                kind=item.kind,
                supports=item.supports,
                content={"summary": item.summary, **item.content},
                produced_by=task,
                tool_execution_id=item.tool_execution_id
                if item.tool_execution_id in valid_ids
                else None,
            )
            for item in result.evidence
        ]
    )


# --- policy: what happens after each task -----------------------------------------------------


def on_task_failed(task: AgentTask) -> None:
    scan = task.scan
    if _scan_is_closed(scan):
        return
    if task.finding_id is not None:
        finding = task.finding
        if finding.status not in FINDING_TERMINAL and task.type != TT.CREATE_PULL_REQUEST:
            transition(finding, FS.ERROR, reason=f"{task.type} failed")
        maybe_finish_scan(scan)
        return
    _fail_scan(scan, f"{task.type} failed")


def on_task_completed(task: AgentTask, result: AgentResult) -> None:
    scan = task.scan
    if _scan_is_closed(scan):
        return
    step = _POLICY.get(task.type)
    if step is not None:
        step(task, result)
    maybe_finish_scan(scan)


def _after_prepare(task, result):
    transition(task.scan, task.scan.status, reason="repository ready", phase=ScanPhase.MAPPING)
    create_task(task.scan, TT.MAP_APPLICATION)


def _after_map(task, result):
    transition(task.scan, task.scan.status, reason="app mapped", phase=ScanPhase.DETECTING)
    create_task(task.scan, TT.RUN_STATIC_SCANS)


def _after_static_scans(task, result):
    create_task(task.scan, TT.ANALYZE_FINDINGS, input={"static_scan_task_id": task.pk})


def _after_analysis(task, result):
    scan = task.scan
    transition(scan, scan.status, reason="findings created", phase=ScanPhase.PROCESSING_FINDINGS)
    for finding in scan.findings.filter(status=FS.CANDIDATE):
        transition(finding, FS.INVESTIGATING, reason="candidate from analysis")
        create_task(scan, TT.INVESTIGATE_FINDING, finding=finding)


def needs_runtime_validation(finding: Finding) -> bool:
    """Access control, injection and auth issues are exploited in the sandbox — unless the
    code lives in a frontend app (D-039): then the static evidence confirms it."""
    if finding.category not in RUNTIME_CATEGORIES:
        return False
    from scans.apps import app_for_file

    apps = ((finding.scan.app_map or {}).get("framework") or {}).get("apps") or []
    app = app_for_file(apps, finding.file_path or "")
    return not (app and app.get("role") == "frontend")


def _after_investigation(task, result):
    finding = task.finding
    verdict = result.output.get("verdict", "inconclusive")
    runtime = needs_runtime_validation(finding)
    if verdict == "refuted":
        transition(finding, FS.REJECTED, reason="investigation found evidence against")
    elif runtime:
        transition(finding, FS.VALIDATING, reason=f"investigation verdict: {verdict}")
        create_task(task.scan, TT.VALIDATE_FINDING, finding=finding, input=result.output)
    elif verdict == "supported":
        transition(finding, FS.CONFIRMED, reason="confirmed from static evidence")
        _start_remediation(finding)
    else:
        transition(finding, FS.UNVALIDATED, reason="static evidence inconclusive")


def _after_validation(task, result):
    finding = task.finding
    outcome = result.output.get("outcome")
    if outcome == "confirmed":
        transition(finding, FS.CONFIRMED, reason="exploit reproduced in sandbox")
        _start_remediation(finding)
    elif outcome == "not_reproduced":
        transition(finding, FS.REJECTED, reason="exploit did not reproduce in sandbox")
    elif _investigation_supported(finding):
        # The app could not be attacked in the sandbox (no sign-up route, app would not
        # start, …) but the code evidence is strong: confirm statically and fix; the fix is
        # verified by tests plus a scanner re-scan instead of an exploit replay (D-046).
        transition(
            finding,
            FS.CONFIRMED,
            reason=f"confirmed from static evidence (live check not possible: {outcome})",
        )
        _start_remediation(finding)
    else:
        transition(finding, FS.UNVALIDATED, reason=f"validation outcome: {outcome}")


def _investigation_supported(finding: Finding) -> bool:
    investigation = (
        AgentTask.objects.filter(
            finding=finding, type=TT.INVESTIGATE_FINDING, status=TaskStatus.COMPLETED
        )
        .order_by("-id")
        .first()
    )
    return bool(
        investigation
        and (investigation.result or {}).get("output", {}).get("verdict") == "supported"
    )


def _start_remediation(finding: Finding, feedback: dict | None = None) -> None:
    transition(finding, FS.PATCHING, reason="generating patch")
    create_task(finding.scan, TT.GENERATE_PATCH, finding=finding, input=feedback or {})


def _after_patch(task, result):
    finding = task.finding
    patch_id = result.output.get("patch_id")
    if not patch_id:
        transition(
            finding,
            FS.MANUAL_FIX,
            reason="no safe automatic fix for this code; step-by-step guidance attached",
        )
        return
    transition(finding, FS.TESTING, reason=f"testing patch {patch_id}")
    create_task(task.scan, TT.RUN_TESTS, finding=finding, input={"patch_id": patch_id})


def _after_tests(task, result):
    create_task(
        task.scan,
        TT.RECORD_VERIFICATION,
        finding=task.finding,
        input={**task.input, "test_task_id": task.pk, **result.output},
    )


def _after_verification(task, result):
    finding = task.finding
    if result.output.get("fixed") is True:
        transition(finding, FS.FIXED, reason="exploit blocked and tests pass")
        create_task(
            task.scan,
            TT.HUMAN_REVIEW,
            finding=finding,
            input={"patch_id": task.input.get("patch_id")},
        )
        return
    if finding.patches.count() < settings.REMEDIATION_MAX_ATTEMPTS:
        transition(finding, FS.PATCHING, reason="fix failed verification; retrying")
        create_task(
            task.scan,
            TT.GENERATE_PATCH,
            finding=finding,
            input={"previous_patch_id": task.input.get("patch_id"), "feedback": result.output},
        )
    else:
        transition(finding, FS.FIX_FAILED, reason="remediation attempts exhausted")


def _after_pull_request(task, result):
    transition(task.finding, FS.PR_OPENED, reason=f"PR opened: {result.output.get('url', '')}")


_POLICY = {
    TT.PREPARE_REPOSITORY: _after_prepare,
    TT.MAP_APPLICATION: _after_map,
    TT.RUN_STATIC_SCANS: _after_static_scans,
    TT.ANALYZE_FINDINGS: _after_analysis,
    TT.INVESTIGATE_FINDING: _after_investigation,
    TT.VALIDATE_FINDING: _after_validation,
    TT.GENERATE_PATCH: _after_patch,
    TT.RUN_TESTS: _after_tests,
    TT.RECORD_VERIFICATION: _after_verification,
    TT.CREATE_PULL_REQUEST: _after_pull_request,
}


# --- human review gate (Feature 10) -----------------------------------------------------------


@transaction.atomic
def record_review(finding: Finding, reviewer, decision: str, comment: str = ""):
    """Record a human decision on a fixed finding; only an approval can lead to a PR."""
    from remediation.models import Approval, ApprovalDecision

    finding = Finding.objects.select_for_update().get(pk=finding.pk)
    if finding.status != FS.FIXED:
        raise ValueError(f"finding F-{finding.pk} is {finding.status}, not awaiting review")
    gate = finding.tasks.filter(type=TT.HUMAN_REVIEW, status=TaskStatus.WAITING_APPROVAL).first()
    patch = finding.patches.order_by("-version").first()
    if gate is None or patch is None:
        raise ValueError(f"finding F-{finding.pk} has no pending review")
    approval = Approval.objects.create(
        finding=finding, patch=patch, reviewer=reviewer, decision=decision, comment=comment
    )
    actor = f"user:{reviewer.pk}"
    if decision == ApprovalDecision.APPROVED:
        transition(
            gate,
            TaskStatus.COMPLETED,
            reason="approved",
            actor=actor,
            result={"approval_id": approval.pk},
        )
        transition(finding, FS.APPROVED, reason="approved by reviewer", actor=actor)
        create_task(
            finding.scan,
            TT.CREATE_PULL_REQUEST,
            finding=finding,
            input={"approval_id": approval.pk, "patch_id": patch.pk},
        )
    else:
        transition(
            gate,
            TaskStatus.FAILED,
            reason="rejected",
            actor=actor,
            error={"code": "rejected", "message": comment[:500]},
        )
        transition(finding, FS.PATCH_REJECTED, reason="rejected by reviewer", actor=actor)
    maybe_finish_scan(finding.scan)
    return approval


# --- watchdog: tasks whose worker died ---------------------------------------------------------


def recover_stale_tasks() -> int:
    """A worker killed mid-task (hard time limit, crash, restart) leaves its task `running`.
    Treat anything running longer than its timeout + grace as a timed-out attempt: retry it
    within max_attempts, otherwise fail it (and its finding / scan) — never leave it hanging."""
    from datetime import timedelta

    from django.utils import timezone

    now = timezone.now()
    recovered = 0
    for task in AgentTask.objects.filter(status=TaskStatus.RUNNING).select_related("scan"):
        deadline = (task.started_at or task.updated_at) + timedelta(
            seconds=task.timeout_seconds + settings.TASK_WATCHDOG_GRACE_SECONDS
        )
        if deadline > now:
            continue
        _on_failure(
            task,
            "worker_lost",
            "the worker stopped while running this task (timeout or restart)",
            retry=True,
        )
        recovered += 1
    # Queued tasks whose message was lost (e.g. a delayed retry dropped by a worker restart):
    # send them again. execute_task is idempotent, so a duplicate delivery is harmless.
    stale_queue = now - timedelta(seconds=settings.TASK_WATCHDOG_REQUEUE_SECONDS)
    for task in AgentTask.objects.filter(
        status=TaskStatus.QUEUED, updated_at__lt=stale_queue, scan__status=ScanStatus.RUNNING
    ):
        AgentTask.objects.filter(pk=task.pk).update(updated_at=now)
        _enqueue(task)
        recovered += 1
    # Agent runs left "running" by a dead worker.
    from agents.models import AgentRun, RunStatus

    AgentRun.objects.filter(status=RunStatus.RUNNING).exclude(
        task__status=TaskStatus.RUNNING
    ).update(
        status=RunStatus.FAILED,
        finished_at=now,
        error={"code": "worker_lost", "message": "worker stopped during this run"},
    )
    return recovered
