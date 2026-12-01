from django.db import models

from vibeshield.model_base import TimeStampedModel, TrackedExecution


class AgentKey(models.TextChoices):
    MAPPER = "mapper"
    SECURITY_ANALYZER = "security_analyzer"
    INVESTIGATION = "investigation"
    VALIDATION = "validation"
    REMEDIATION = "remediation"
    TEST_VERIFICATION = "test_verification"


class TaskType(models.TextChoices):
    """Architecture §4.1. Queue routing lives in vibeshield/queues.py."""

    PREPARE_REPOSITORY = "PREPARE_REPOSITORY"
    MAP_APPLICATION = "MAP_APPLICATION"
    RUN_STATIC_SCANS = "RUN_STATIC_SCANS"
    ANALYZE_FINDINGS = "ANALYZE_FINDINGS"
    INVESTIGATE_FINDING = "INVESTIGATE_FINDING"
    VALIDATE_FINDING = "VALIDATE_FINDING"
    GENERATE_PATCH = "GENERATE_PATCH"
    RUN_TESTS = "RUN_TESTS"
    RECORD_VERIFICATION = "RECORD_VERIFICATION"
    HUMAN_REVIEW = "HUMAN_REVIEW"
    CREATE_PULL_REQUEST = "CREATE_PULL_REQUEST"


class TaskStatus(models.TextChoices):
    """Architecture §6.1. Transitions are enforced by the Orchestrator (Feature 11)."""

    QUEUED = "queued"
    RUNNING = "running"
    WAITING_APPROVAL = "waiting_approval"
    FAILED = "failed"
    COMPLETED = "completed"
    CANCELLED = "cancelled"


class RunStatus(models.TextChoices):
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"


class Agent(TimeStampedModel):
    key = models.CharField(max_length=40, choices=AgentKey.choices, unique=True)
    name = models.CharField(max_length=100)
    description = models.TextField(blank=True)
    system_prompt_version = models.CharField(max_length=20, default="v1")
    # Tool whitelist (design rule 3); enforced by the Tool Executor (Feature 12).
    allowed_tools = models.ManyToManyField("tools.Tool", blank=True, related_name="agents")
    enabled = models.BooleanField(default=True)

    def __str__(self) -> str:
        return self.key


class AgentTask(TimeStampedModel, TrackedExecution):
    """The task envelope (design doc §6). Agents only talk through these and shared state."""

    scan = models.ForeignKey("scans.Scan", on_delete=models.CASCADE, related_name="tasks")
    finding = models.ForeignKey(
        "findings.Finding", null=True, blank=True, on_delete=models.CASCADE, related_name="tasks"
    )
    # Null for system tasks (PREPARE_REPOSITORY, CREATE_PULL_REQUEST) and HUMAN_REVIEW.
    agent = models.ForeignKey(
        Agent, null=True, blank=True, on_delete=models.PROTECT, related_name="tasks"
    )
    type = models.CharField(max_length=40, choices=TaskType.choices)
    queue = models.CharField(max_length=40, blank=True)
    input = models.JSONField(default=dict, blank=True)
    constraints = models.JSONField(default=dict, blank=True)
    status = models.CharField(max_length=20, choices=TaskStatus.choices, default=TaskStatus.QUEUED)
    attempt = models.PositiveSmallIntegerField(default=0)
    max_attempts = models.PositiveSmallIntegerField(default=3)  # D-018
    timeout_seconds = models.PositiveIntegerField(default=600)
    depends_on = models.ManyToManyField(
        "self", symmetrical=False, blank=True, related_name="dependents"
    )
    # Validated AgentResult (architecture §4).
    result = models.JSONField(null=True, blank=True)
    celery_task_id = models.CharField(max_length=255, blank=True)

    class Meta:
        indexes = [models.Index(fields=["scan", "status"])]
        ordering = ["created_at"]

    def __str__(self) -> str:
        return f"T-{self.pk} {self.type}"


class AgentRun(TrackedExecution):
    """One attempt at executing an AgentTask."""

    task = models.ForeignKey(AgentTask, on_delete=models.CASCADE, related_name="runs")
    attempt_no = models.PositiveSmallIntegerField()
    llm_provider = models.CharField(max_length=40, blank=True)
    llm_model = models.CharField(max_length=100, blank=True)
    prompt_tokens = models.PositiveIntegerField(default=0)
    completion_tokens = models.PositiveIntegerField(default=0)
    iterations = models.PositiveSmallIntegerField(default=0)
    transcript = models.JSONField(default=list, blank=True)
    status = models.CharField(max_length=20, choices=RunStatus.choices, default=RunStatus.RUNNING)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["task", "attempt_no"], name="unique_run_per_attempt")
        ]

    def __str__(self) -> str:
        return f"Run {self.attempt_no} of T-{self.task_id}"


class StateTransition(models.Model):
    """Audit record of every Scan/Finding/AgentTask state change (Features 11 + 14, D-029)."""

    scan = models.ForeignKey("scans.Scan", on_delete=models.CASCADE, related_name="transitions")
    object_type = models.CharField(max_length=20)  # scan | finding | agenttask
    object_id = models.BigIntegerField()
    from_state = models.CharField(max_length=30)
    to_state = models.CharField(max_length=30)
    reason = models.TextField(blank=True)
    actor = models.CharField(max_length=60, default="orchestrator")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["created_at", "id"]
        indexes = [models.Index(fields=["object_type", "object_id"])]

    def __str__(self) -> str:
        return f"{self.object_type}:{self.object_id} {self.from_state}->{self.to_state}"
