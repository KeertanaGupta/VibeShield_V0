"""Celery queues and routing (design doc §12, architecture §4.1).

Every agent task is executed by one Celery task that receives only an AgentTask id plus its
type; the type decides the queue. This module is the single source of that mapping.
"""

from kombu import Queue

SCAN_QUEUE = "scan_queue"
ANALYSIS_QUEUE = "analysis_queue"
INVESTIGATION_QUEUE = "investigation_queue"
VALIDATION_QUEUE = "validation_queue"
REMEDIATION_QUEUE = "remediation_queue"
TESTING_QUEUE = "testing_queue"

QUEUE_NAMES = (
    SCAN_QUEUE,
    ANALYSIS_QUEUE,
    INVESTIGATION_QUEUE,
    VALIDATION_QUEUE,
    REMEDIATION_QUEUE,
    TESTING_QUEUE,
)

# worker-core never executes repository code; worker-sandbox is the only Docker-capable worker.
CORE_WORKER_QUEUES = (SCAN_QUEUE, ANALYSIS_QUEUE, INVESTIGATION_QUEUE, REMEDIATION_QUEUE)
SANDBOX_WORKER_QUEUES = (VALIDATION_QUEUE, TESTING_QUEUE)

CELERY_QUEUES = tuple(Queue(name, routing_key=name) for name in QUEUE_NAMES)

# Task type -> queue. HUMAN_REVIEW is a gate task and is never queued.
TASK_TYPE_QUEUE: dict[str, str | None] = {
    "PREPARE_REPOSITORY": SCAN_QUEUE,
    "MAP_APPLICATION": SCAN_QUEUE,
    "RUN_STATIC_SCANS": ANALYSIS_QUEUE,
    "ANALYZE_FINDINGS": ANALYSIS_QUEUE,
    "INVESTIGATE_FINDING": INVESTIGATION_QUEUE,
    "VALIDATE_FINDING": VALIDATION_QUEUE,
    "GENERATE_PATCH": REMEDIATION_QUEUE,
    "RUN_TESTS": TESTING_QUEUE,
    "RECORD_VERIFICATION": TESTING_QUEUE,
    "HUMAN_REVIEW": None,
    "CREATE_PULL_REQUEST": REMEDIATION_QUEUE,
}

EXECUTE_AGENT_TASK = "agents.execute_agent_task"
PING_TASK = "vibeshield.ping"


def queue_for_task_type(task_type: str) -> str:
    """Return the queue for an AgentTask type; raise for unknown or non-queued types."""
    if task_type not in TASK_TYPE_QUEUE:
        raise ValueError(f"Unknown task type: {task_type}")
    queue = TASK_TYPE_QUEUE[task_type]
    if queue is None:
        raise ValueError(f"Task type {task_type} is a gate task and is never queued")
    return queue


def route_task(name, args, kwargs, options, task=None, **kw):
    """Celery router: route agent tasks by their type; diagnostics ping by explicit queue."""
    kwargs = kwargs or {}
    if name == EXECUTE_AGENT_TASK:
        return {"queue": queue_for_task_type(kwargs["task_type"])}
    if name == PING_TASK and kwargs.get("queue") in QUEUE_NAMES:
        return {"queue": kwargs["queue"]}
    return None
