"""Celery entry point for every agent task (Feature 13). Routing by type: vibeshield/queues.py."""

from celery import shared_task

from vibeshield.queues import EXECUTE_AGENT_TASK


@shared_task(name=EXECUTE_AGENT_TASK, acks_late=True)
def execute_agent_task(agent_task_id: int, task_type: str) -> None:
    from agents.orchestrator import execute_task

    execute_task(agent_task_id)
