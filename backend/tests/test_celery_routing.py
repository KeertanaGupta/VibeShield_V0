import pytest

from agents.models import TaskType
from vibeshield import queues
from vibeshield.celery import app


def test_six_queues_are_configured():
    configured = {q.name for q in app.conf.task_queues}
    assert configured == {
        "scan_queue",
        "analysis_queue",
        "investigation_queue",
        "validation_queue",
        "remediation_queue",
        "testing_queue",
    }


def test_every_task_type_has_a_queue_entry():
    assert set(queues.TASK_TYPE_QUEUE) == set(TaskType.values)


@pytest.mark.parametrize(
    ("task_type", "expected_queue"),
    [
        ("PREPARE_REPOSITORY", "scan_queue"),
        ("MAP_APPLICATION", "scan_queue"),
        ("RUN_STATIC_SCANS", "analysis_queue"),
        ("ANALYZE_FINDINGS", "analysis_queue"),
        ("INVESTIGATE_FINDING", "investigation_queue"),
        ("VALIDATE_FINDING", "validation_queue"),
        ("GENERATE_PATCH", "remediation_queue"),
        ("RUN_TESTS", "testing_queue"),
        ("RECORD_VERIFICATION", "testing_queue"),
        ("CREATE_PULL_REQUEST", "remediation_queue"),
    ],
)
def test_router_sends_agent_tasks_to_their_queue(task_type, expected_queue):
    route = queues.route_task(
        queues.EXECUTE_AGENT_TASK, (), {"agent_task_id": 1, "task_type": task_type}, {}
    )
    assert route == {"queue": expected_queue}


def test_human_review_is_never_queued():
    with pytest.raises(ValueError):
        queues.queue_for_task_type("HUMAN_REVIEW")


def test_unknown_task_type_is_rejected():
    with pytest.raises(ValueError):
        queues.queue_for_task_type("RUN_SHELL")


def test_runtime_queues_only_go_to_the_sandbox_worker():
    assert set(queues.SANDBOX_WORKER_QUEUES) == {"validation_queue", "testing_queue"}
    assert not set(queues.SANDBOX_WORKER_QUEUES) & set(queues.CORE_WORKER_QUEUES)
    assert set(queues.SANDBOX_WORKER_QUEUES) | set(queues.CORE_WORKER_QUEUES) == set(
        queues.QUEUE_NAMES
    )
