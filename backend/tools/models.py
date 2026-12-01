from django.db import models

from vibeshield.model_base import TimeStampedModel, TrackedExecution


class ToolCategory(models.TextChoices):
    """Design doc §11."""

    REPOSITORY = "repository"
    APPLICATION = "application"
    SECURITY = "security"
    RUNTIME = "runtime"
    TESTING = "testing"
    REMEDIATION = "remediation"
    GITHUB = "github"


class Tool(TimeStampedModel):
    name = models.CharField(max_length=60, unique=True)
    category = models.CharField(max_length=20, choices=ToolCategory.choices)
    description = models.TextField(blank=True)
    args_schema = models.JSONField(default=dict, blank=True)  # JSON Schema from Pydantic
    requires_approval = models.BooleanField(default=False)
    timeout_seconds = models.PositiveIntegerField(default=60)
    enabled = models.BooleanField(default=True)

    def __str__(self) -> str:
        return self.name


class ToolExecutionStatus(models.TextChoices):
    DENIED = "denied"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    TIMED_OUT = "timed_out"


class ToolExecution(TrackedExecution):
    """Audit record of every tool call, including denied ones (Feature 14).

    Links use SET_NULL/PROTECT so the audit trail outlives the records it describes.
    """

    # Null when the requested tool does not exist; `tool_name` always records what was asked.
    tool = models.ForeignKey(
        Tool, null=True, blank=True, on_delete=models.PROTECT, related_name="executions"
    )
    tool_name = models.CharField(max_length=100, default="")
    agent_task = models.ForeignKey(
        "agents.AgentTask",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="tool_executions",
    )
    agent_run = models.ForeignKey(
        "agents.AgentRun",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="tool_executions",
    )
    caller = models.CharField(max_length=40)  # agent key or "system"
    arguments = models.JSONField(default=dict, blank=True)
    status = models.CharField(max_length=20, choices=ToolExecutionStatus.choices)
    denial_reason = models.CharField(max_length=500, blank=True)
    output = models.JSONField(null=True, blank=True)  # truncated
    output_sha256 = models.CharField(max_length=64, blank=True)
    duration_ms = models.PositiveIntegerField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["created_at"]
        indexes = [models.Index(fields=["agent_task", "created_at"])]

    def __str__(self) -> str:
        return f"TE-{self.pk} {self.caller}:{self.tool_name} {self.status}"
