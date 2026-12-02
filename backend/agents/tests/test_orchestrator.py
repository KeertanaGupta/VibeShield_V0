"""Agent Orchestrator (Feature 11): policy, retries, gates and the audit of transitions.

Handlers are replaced with small fakes; a synchronous in-test queue stands in for Celery.
"""

import pytest
from django.utils import timezone

from agents import orchestrator
from agents.handlers import NonRetryableError, override_handler
from agents.models import AgentTask, StateTransition, TaskType
from agents.schemas import AgentResult
from agents.state_machine import IllegalTransition, transition
from findings.models import Evidence, Finding
from remediation.models import Patch

pytestmark = pytest.mark.django_db
TT = TaskType


class Queue:
    def __init__(self):
        self.pending: list[int] = []

    def __call__(self, task, countdown=0):
        self.pending.append(task.pk)

    def run(self, limit=100):
        steps = 0
        while self.pending and steps < limit:
            orchestrator.execute_task(self.pending.pop(0))
            steps += 1
        assert not self.pending, "queue did not drain"


@pytest.fixture
def queue(monkeypatch):
    q = Queue()
    monkeypatch.setattr(orchestrator, "_enqueue", q)
    return q


@pytest.fixture
def handlers():
    replaced = {}

    def set_handler(task_type, func):
        if task_type not in replaced:
            replaced[task_type] = override_handler(task_type, func)
        else:
            override_handler(task_type, func)

    yield set_handler
    for task_type, previous in replaced.items():
        override_handler(task_type, previous)


def ok(output=None, evidence=None, confidence=0.9):
    return AgentResult(
        status="succeeded", confidence=confidence, output=output or {}, evidence=evidence or []
    )


@pytest.fixture
def pipeline(handlers, scan):
    """Fake handlers for the happy path; individual tests override some of them."""
    state = {
        "category": "broken_access_control",
        "verdict": "supported",
        "outcome": "confirmed",
        "fixed": [True],
    }

    def analyze(task):
        Finding.objects.create(
            scan=task.scan,
            category=state["category"],
            title="IDOR on /api/orders/{id}",
            severity="high",
            confidence=0.6,
            route="/api/orders/{id}",
            source="semgrep",
            owasp_category="A01:2021",
            cwe_id="CWE-639",
        )
        return ok()

    def patch(task):
        version = task.finding.patches.count() + 1
        p = Patch.objects.create(finding=task.finding, version=version, diff="+ownership check")
        return ok({"patch_id": p.pk})

    def verify(task):
        fixed = state["fixed"].pop(0) if state["fixed"] else False
        return ok({"fixed": fixed})

    handlers(TT.PREPARE_REPOSITORY, lambda t: ok({"commit_sha": "abc"}))
    handlers(TT.MAP_APPLICATION, lambda t: ok())
    handlers(TT.RUN_STATIC_SCANS, lambda t: ok())
    handlers(TT.ANALYZE_FINDINGS, analyze)
    handlers(
        TT.INVESTIGATE_FINDING,
        lambda t: ok(
            {"verdict": state["verdict"]},
            evidence=[{"kind": "code_snippet", "supports": "for", "summary": "no owner check"}],
        ),
    )
    handlers(TT.VALIDATE_FINDING, lambda t: ok({"outcome": state["outcome"]}))
    handlers(TT.GENERATE_PATCH, patch)
    handlers(TT.RUN_TESTS, lambda t: ok({"exploit_after": 403, "tests_passed": True}))
    handlers(TT.RECORD_VERIFICATION, verify)
    handlers(TT.CREATE_PULL_REQUEST, lambda t: ok({"url": "https://github.com/x/y/pull/1"}))
    return state


def statuses(scan):
    return [t.type for t in scan.tasks.order_by("id")]


def test_happy_path_to_pull_request(queue, pipeline, scan, user):
    orchestrator.start_scan(scan)
    queue.run()
    scan.refresh_from_db()
    finding = scan.findings.get()
    assert finding.status == "fixed"
    assert scan.status == "awaiting_review" and scan.phase == "done"
    assert statuses(scan) == [
        "PREPARE_REPOSITORY",
        "MAP_APPLICATION",
        "RUN_STATIC_SCANS",
        "ANALYZE_FINDINGS",
        "INVESTIGATE_FINDING",
        "VALIDATE_FINDING",
        "GENERATE_PATCH",
        "RUN_TESTS",
        "RECORD_VERIFICATION",
        "HUMAN_REVIEW",
    ]
    review = scan.tasks.get(type=TT.HUMAN_REVIEW)
    assert review.status == "waiting_approval"
    assert Evidence.objects.filter(finding=finding, supports="for").count() == 1

    orchestrator.record_review(finding, user, "approved", "looks right")
    queue.run()
    finding.refresh_from_db()
    scan.refresh_from_db()
    assert finding.status == "pr_opened"
    assert scan.status == "completed"
    history = list(
        StateTransition.objects.filter(object_type="finding", object_id=finding.pk).values_list(
            "to_state", flat=True
        )
    )
    assert history == [
        "investigating",
        "validating",
        "confirmed",
        "patching",
        "testing",
        "fixed",
        "approved",
        "pr_opened",
    ]
    assert StateTransition.objects.filter(actor=f"user:{user.pk}").exists()


def test_refuted_investigation_rejects_finding(queue, pipeline, scan):
    pipeline["verdict"] = "refuted"
    orchestrator.start_scan(scan)
    queue.run()
    scan.refresh_from_db()
    assert scan.findings.get().status == "rejected"
    assert scan.status == "completed"


def test_static_only_category_skips_sandbox(queue, pipeline, scan):
    pipeline["category"] = "exposed_secret"
    orchestrator.start_scan(scan)
    queue.run()
    assert "VALIDATE_FINDING" not in statuses(scan)
    assert scan.findings.get().status == "fixed"


def test_inconclusive_static_finding_is_unvalidated(queue, pipeline, scan):
    pipeline["category"] = "vulnerable_dependency"
    pipeline["verdict"] = "inconclusive"
    orchestrator.start_scan(scan)
    queue.run()
    assert scan.findings.get().status == "unvalidated"


def test_exploit_not_reproduced_rejects(queue, pipeline, scan):
    pipeline["outcome"] = "not_reproduced"
    orchestrator.start_scan(scan)
    queue.run()
    assert scan.findings.get().status == "rejected"


def test_failed_fixes_retry_then_fix_failed(queue, pipeline, scan):
    pipeline["fixed"] = [False, False]
    orchestrator.start_scan(scan)
    queue.run()
    finding = scan.findings.get()
    assert finding.status == "fix_failed"
    assert finding.patches.count() == 2  # REMEDIATION_MAX_ATTEMPTS
    scan.refresh_from_db()
    assert scan.status == "completed"


def test_second_patch_can_succeed(queue, pipeline, scan):
    pipeline["fixed"] = [False, True]
    orchestrator.start_scan(scan)
    queue.run()
    assert scan.findings.get().status == "fixed"


def test_transient_failure_is_retried(queue, pipeline, handlers, scan):
    calls = []

    def flaky(task):
        calls.append(task.attempt)
        if len(calls) == 1:
            raise RuntimeError("LLM overloaded")
        return ok()

    handlers(TT.MAP_APPLICATION, flaky)
    orchestrator.start_scan(scan)
    queue.run()
    task = scan.tasks.get(type=TT.MAP_APPLICATION)
    assert calls == [1, 2]
    assert task.status == "completed" and task.attempt == 2


def test_exhausted_retries_fail_the_scan(queue, pipeline, handlers, scan):
    def broken(task):
        raise RuntimeError("always broken")

    handlers(TT.MAP_APPLICATION, broken)
    orchestrator.start_scan(scan)
    queue.run()
    task = scan.tasks.get(type=TT.MAP_APPLICATION)
    scan.refresh_from_db()
    assert task.status == "failed" and task.attempt == 3
    assert task.error["code"] == "RuntimeError"
    assert scan.status == "failed"


def test_non_retryable_error_fails_immediately(queue, pipeline, handlers, scan):
    def bad(task):
        raise NonRetryableError("repository is gone", code="repo_missing")

    handlers(TT.PREPARE_REPOSITORY, bad)
    orchestrator.start_scan(scan)
    queue.run()
    task = scan.tasks.get()
    assert task.attempt == 1 and task.error["code"] == "repo_missing"


def test_finding_task_failure_marks_only_that_finding(queue, pipeline, handlers, scan):
    def broken(task):
        raise RuntimeError("sandbox crashed")

    handlers(TT.VALIDATE_FINDING, broken)
    orchestrator.start_scan(scan)
    queue.run()
    scan.refresh_from_db()
    assert scan.findings.get().status == "error"
    assert scan.status == "completed"


def test_missing_handler_fails_task(queue, handlers, scan):
    handlers(TT.PREPARE_REPOSITORY, None)
    orchestrator.start_scan(scan)
    queue.run()
    assert scan.tasks.get().error["code"] == "no_handler"


def test_rejected_review_opens_no_pr(queue, pipeline, scan, user):
    orchestrator.start_scan(scan)
    queue.run()
    finding = scan.findings.get()
    orchestrator.record_review(finding, user, "rejected", "patch breaks checkout")
    queue.run()
    finding.refresh_from_db()
    scan.refresh_from_db()
    assert finding.status == "patch_rejected"
    assert not scan.tasks.filter(type=TT.CREATE_PULL_REQUEST).exists()
    assert scan.status == "completed"


def test_review_requires_fixed_finding(pipeline, finding, user):
    with pytest.raises(ValueError):
        orchestrator.record_review(finding, user, "approved")


def test_illegal_transitions_are_refused(finding):
    with pytest.raises(IllegalTransition):
        transition(finding, "fixed")
    with pytest.raises(IllegalTransition):
        transition(finding, "pr_opened")


def test_cancel_stops_pending_work(queue, pipeline, scan):
    orchestrator.start_scan(scan)
    orchestrator.cancel_scan(scan)
    queue.run()  # the queued task is skipped
    scan.refresh_from_db()
    assert scan.status == "cancelled"
    assert scan.tasks.get().status == "cancelled"


def test_execute_task_is_idempotent(queue, pipeline, scan):
    orchestrator.start_scan(scan)
    task_id = queue.pending[0]
    queue.run()
    task = AgentTask.objects.get(pk=task_id)
    finished = task.finished_at
    orchestrator.execute_task(task_id)  # duplicate delivery
    task.refresh_from_db()
    assert task.finished_at == finished and task.attempt == 1


def test_enqueue_routes_through_celery_after_commit(
    monkeypatch, scan, django_capture_on_commit_callbacks
):
    from agents import tasks as celery_tasks

    sent = []

    class FakeResult:
        id = "celery-123"

    def fake_apply_async(**kwargs):
        sent.append(kwargs)
        return FakeResult()

    monkeypatch.setattr(celery_tasks.execute_agent_task, "apply_async", fake_apply_async)
    with django_capture_on_commit_callbacks(execute=True):
        orchestrator.start_scan(scan)
    task = scan.tasks.get()
    assert sent[0]["kwargs"] == {"agent_task_id": task.pk, "task_type": "PREPARE_REPOSITORY"}
    assert sent[0]["soft_time_limit"] == task.timeout_seconds
    task.refresh_from_db()
    assert task.celery_task_id == "celery-123" and task.queue == "scan_queue"


def test_scan_start_is_audited(queue, scan):
    orchestrator.start_scan(scan)
    row = StateTransition.objects.get(object_type="scan")
    assert (row.from_state, row.to_state) == ("queued", "running")
    assert row.created_at <= timezone.now()


def test_watchdog_retries_tasks_whose_worker_died(queue, pipeline, scan):
    from datetime import timedelta

    orchestrator.start_scan(scan)
    task = scan.tasks.get()
    queue.pending.clear()
    transition(task, "running", attempt=1)
    AgentTask.objects.filter(pk=task.pk).update(
        started_at=timezone.now() - timedelta(seconds=task.timeout_seconds + 500)
    )
    assert orchestrator.recover_stale_tasks() == 1
    task.refresh_from_db()
    assert task.status == "queued" and task.error["code"] == "worker_lost"
    assert queue.pending == [task.pk]


def test_watchdog_leaves_healthy_tasks_alone(queue, pipeline, scan):
    orchestrator.start_scan(scan)
    transition(scan.tasks.get(), "running", attempt=1)
    assert orchestrator.recover_stale_tasks() == 0


def test_watchdog_resends_lost_queued_tasks(queue, pipeline, scan):
    from datetime import timedelta

    orchestrator.start_scan(scan)
    task = scan.tasks.get()
    queue.pending.clear()  # the message was lost
    AgentTask.objects.filter(pk=task.pk).update(updated_at=timezone.now() - timedelta(minutes=10))
    assert orchestrator.recover_stale_tasks() == 1
    assert queue.pending == [task.pk]


def test_untestable_but_supported_finding_is_fixed_from_static_evidence(queue, pipeline, scan):
    """D-046: no live check possible (e.g. no sign-up route) -> fix on strong code evidence."""
    pipeline["outcome"] = "not_validatable"
    orchestrator.start_scan(scan)
    queue.run()
    finding = scan.findings.get()
    assert finding.status == "fixed"
    assert StateTransition.objects.filter(
        object_type="finding",
        object_id=finding.pk,
        to_state="confirmed",
        reason__startswith="confirmed from static evidence",
    ).exists()


def test_untestable_and_inconclusive_finding_stays_unvalidated(queue, pipeline, scan):
    pipeline["outcome"] = "not_validatable"
    pipeline["verdict"] = "inconclusive"
    orchestrator.start_scan(scan)
    queue.run()
    assert scan.findings.get().status == "unvalidated"
