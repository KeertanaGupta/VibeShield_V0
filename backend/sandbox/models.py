from django.db import models

from vibeshield.model_base import TrackedExecution


class SandboxPurpose(models.TextChoices):
    VALIDATION = "validation"
    REGRESSION = "regression"
    TESTS = "tests"


class SandboxStatus(models.TextChoices):
    QUEUED = "queued"
    BUILDING = "building"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    TIMED_OUT = "timed_out"


class SandboxRun(TrackedExecution):
    """One isolated run of a target app (architecture §8). Destroyed after every run."""

    scan = models.ForeignKey("scans.Scan", on_delete=models.CASCADE, related_name="sandbox_runs")
    finding = models.ForeignKey(
        "findings.Finding",
        null=True,
        blank=True,
        on_delete=models.CASCADE,
        related_name="sandbox_runs",
    )
    agent_task = models.ForeignKey(
        "agents.AgentTask",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="sandbox_runs",
    )
    patch = models.ForeignKey(
        "remediation.Patch",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="sandbox_runs",
    )
    purpose = models.CharField(max_length=20, choices=SandboxPurpose.choices)
    workspace_ref = models.CharField(max_length=500, blank=True)
    container_ids = models.JSONField(default=list, blank=True)
    image = models.CharField(max_length=300, blank=True)
    limits = models.JSONField(default=dict, blank=True)
    network = models.CharField(max_length=100, blank=True)
    status = models.CharField(
        max_length=20, choices=SandboxStatus.choices, default=SandboxStatus.QUEUED
    )
    exit_code = models.IntegerField(null=True, blank=True)
    logs_excerpt = models.TextField(blank=True)
    # base_url, container name, port and test-user sessions for the running app (ephemeral).
    runtime = models.JSONField(default=dict, blank=True)
    destroyed_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self) -> str:
        return f"SB-{self.pk} {self.purpose} {self.status}"
