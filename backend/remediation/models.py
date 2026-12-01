from django.conf import settings
from django.db import models

from vibeshield.model_base import TrackedExecution


class PatchStatus(models.TextChoices):
    PROPOSED = "proposed"
    APPLIED = "applied"
    TESTED_OK = "tested_ok"
    TESTED_FAILED = "tested_failed"
    SUPERSEDED = "superseded"


class Patch(models.Model):
    finding = models.ForeignKey(
        "findings.Finding", on_delete=models.CASCADE, related_name="patches"
    )
    version = models.PositiveSmallIntegerField()
    diff = models.TextField()
    files_changed = models.JSONField(default=list, blank=True)
    rationale = models.TextField(blank=True)
    created_by_task = models.ForeignKey(
        "agents.AgentTask",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="patches",
    )
    status = models.CharField(
        max_length=20, choices=PatchStatus.choices, default=PatchStatus.PROPOSED
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["finding", "version"], name="unique_patch_version")
        ]
        ordering = ["finding", "version"]
        verbose_name_plural = "patches"

    def __str__(self) -> str:
        return f"Patch v{self.version} for F-{self.finding_id}"


class TestKind(models.TextChoices):
    UNIT = "unit"
    INTEGRATION = "integration"
    SECURITY_REGRESSION = "security_regression"


class TestRunStatus(models.TextChoices):
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    TIMED_OUT = "timed_out"


class TestRun(TrackedExecution):
    __test__ = False  # not a pytest test class

    finding = models.ForeignKey(
        "findings.Finding", on_delete=models.CASCADE, related_name="test_runs"
    )
    patch = models.ForeignKey(
        Patch, null=True, blank=True, on_delete=models.CASCADE, related_name="test_runs"
    )
    sandbox_run = models.ForeignKey(
        "sandbox.SandboxRun",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="test_runs",
    )
    kind = models.CharField(max_length=30, choices=TestKind.choices)
    command = models.CharField(max_length=500, blank=True)
    status = models.CharField(
        max_length=20, choices=TestRunStatus.choices, default=TestRunStatus.QUEUED
    )
    passed = models.BooleanField(null=True, blank=True)
    # e.g. {"tests": {"passed": 12, "failed": 0}, "exploit": {"before": 200, "after": 403}}
    summary = models.JSONField(default=dict, blank=True)
    output_excerpt = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self) -> str:
        return f"{self.kind} test for F-{self.finding_id}"


class ApprovalDecision(models.TextChoices):
    APPROVED = "approved"
    REJECTED = "rejected"


class Approval(models.Model):
    """Human review record; `create_pull_request` is impossible without one (design rule 6)."""

    finding = models.ForeignKey(
        "findings.Finding", on_delete=models.CASCADE, related_name="approvals"
    )
    patch = models.ForeignKey(Patch, on_delete=models.PROTECT, related_name="approvals")
    reviewer = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="approvals"
    )
    decision = models.CharField(max_length=10, choices=ApprovalDecision.choices)
    comment = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self) -> str:
        return f"{self.decision} by {self.reviewer_id} for F-{self.finding_id}"
